//! Specialist routing for a target description or a captured endpoint.
//!
//! The catalog is fixed. One signal selects zero or more lanes. No match
//! stays on explore with an empty set. The checklist records that choice.
//! An open, noted, or missing row never refuses a later route, a status
//! read, or any other tool. Child notes are rows in this book. Nothing
//! here starts a probe, opens a socket, or builds a request.

pub const LANES: [&str; 11] = [
    "authn",
    "authz",
    "session",
    "injection",
    "business-logic",
    "idor",
    "ssrf",
    "misconfig",
    "file",
    "input-validation",
    "llm",
];

pub const MAX_SUMMARY: usize = 512;
pub const MAX_PATH: usize = 512;
pub const MAX_HINT: usize = 128;
pub const MAX_TYPE: usize = 128;
pub const MAX_NOTE: usize = 512;
pub const MAX_DECISIONS: usize = 64;
pub const MAX_CHILDREN: usize = 128;

const METHODS: [&str; 9] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Open,
    Routed,
    Noted,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Routed => "routed",
            Self::Noted => "noted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "routed" => Some(Self::Routed),
            "noted" => Some(Self::Noted),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    pub summary: String,
    pub method: String,
    pub signal_path: String,
    pub content_type: String,
    pub auth_hint: String,
}

impl Signal {
    pub fn try_new(
        summary: &str,
        method: &str,
        signal_path: &str,
        content_type: &str,
        auth_hint: &str,
    ) -> Result<Self, String> {
        Ok(Self {
            summary: clean_text("summary", summary, MAX_SUMMARY, true)?,
            method: clean_method(method)?,
            signal_path: clean_path(signal_path)?,
            content_type: clean_type(content_type)?,
            auth_hint: clean_text("auth_hint", auth_hint, MAX_HINT, false)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub specialists: Vec<&'static str>,
    pub rationale: Vec<String>,
    pub disposition: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub id: u64,
    pub summary: String,
    pub method: String,
    pub signal_path: String,
    pub content_type: String,
    pub auth_hint: String,
    pub specialists: Vec<String>,
    pub rationale: Vec<String>,
    pub disposition: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckItem {
    pub lane: &'static str,
    pub status: CheckStatus,
    pub notes: u32,
    pub last_note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildNote {
    pub id: u64,
    pub decision_id: u64,
    pub lane: String,
    pub task: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteOutcome {
    pub id: u64,
    pub disposition: &'static str,
    pub specialists: Vec<String>,
    pub rationale: Vec<String>,
    pub children_added: usize,
    pub mutating: bool,
    pub pending: bool,
    pub review_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    pub decisions: Vec<Decision>,
    pub checklist: Vec<CheckItem>,
    pub children: Vec<ChildNote>,
}

impl Book {
    pub fn new() -> Self {
        Self {
            decisions: Vec::new(),
            checklist: LANES
                .iter()
                .map(|lane| CheckItem {
                    lane,
                    status: CheckStatus::Open,
                    notes: 0,
                    last_note: String::new(),
                })
                .collect(),
            children: Vec::new(),
        }
    }

    pub fn route(&mut self, signal: &Signal, record_notes: bool) -> Result<RouteOutcome, String> {
        if self.decisions.len() >= MAX_DECISIONS {
            return Err(format!(
                "The routing book holds {MAX_DECISIONS} decisions. Read status before adding another."
            ));
        }
        let selection = classify(signal);
        let child_count = if record_notes { selection.specialists.len() } else { 0 };
        if self.children.len() + child_count > MAX_CHILDREN {
            return Err(format!(
                "The routing book holds {MAX_CHILDREN} child notes. Read them before adding more."
            ));
        }
        let id = self.decisions.last().map(|row| row.id.saturating_add(1)).unwrap_or(1);
        let specialists: Vec<String> = selection.specialists.iter().map(|lane| (*lane).to_string()).collect();
        for lane in &specialists {
            self.mark_routed(lane);
        }
        let decision = Decision {
            id,
            summary: signal.summary.clone(),
            method: signal.method.clone(),
            signal_path: signal.signal_path.clone(),
            content_type: signal.content_type.clone(),
            auth_hint: signal.auth_hint.clone(),
            specialists: specialists.clone(),
            rationale: selection.rationale.clone(),
            disposition: selection.disposition.to_string(),
        };
        self.decisions.push(decision);
        if record_notes {
            for lane in &specialists {
                let child_id = self.children.last().map(|row| row.id.saturating_add(1)).unwrap_or(1);
                self.children.push(ChildNote {
                    id: child_id,
                    decision_id: id,
                    lane: lane.clone(),
                    task: child_task(lane),
                    status: "recorded".to_string(),
                });
            }
        }
        Ok(RouteOutcome {
            id,
            disposition: selection.disposition,
            specialists,
            rationale: selection.rationale,
            children_added: child_count,
            mutating: true,
            pending: false,
            review_required: false,
        })
    }

    pub fn note(&mut self, lane: &str, text: &str) -> Result<(), String> {
        let lane = lane.trim();
        if !LANES.contains(&lane) {
            return Err("Choose a catalog lane.".into());
        }
        let text = clean_note(text)?;
        self.mark_noted(lane, &text);
        Ok(())
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut routed = 0;
        let mut noted = 0;
        let mut open = 0;
        for item in &self.checklist {
            match item.status {
                CheckStatus::Routed => routed += 1,
                CheckStatus::Noted => noted += 1,
                CheckStatus::Open => open += 1,
            }
        }
        (routed, noted, open)
    }

    fn mark_routed(&mut self, lane: &str) {
        if let Some(item) = self.checklist.iter_mut().find(|item| item.lane == lane) {
            item.status = CheckStatus::Routed;
        }
    }

    fn mark_noted(&mut self, lane: &str, text: &str) {
        if let Some(item) = self.checklist.iter_mut().find(|item| item.lane == lane) {
            if item.status != CheckStatus::Routed {
                item.status = CheckStatus::Noted;
            }
            item.notes = item.notes.saturating_add(1);
            item.last_note = text.to_string();
        }
    }
}

pub fn classify(signal: &Signal) -> Selection {
    let words = norm(&format!("{} {}", signal.summary, signal.signal_path));
    let hint = norm(&signal.auth_hint);
    let family = body_family(&signal.content_type);
    let mut specialists = Vec::new();
    let mut rationale = Vec::new();
    for lane in LANES {
        if let Some(reason) = reason_for(lane, signal, &words, &hint, family) {
            specialists.push(lane);
            rationale.push(format!("{lane}: {reason}"));
        }
    }
    if specialists.is_empty() {
        Selection {
            specialists,
            rationale: vec!["explore: no catalog lane matched this signal".to_string()],
            disposition: "explore",
        }
    } else {
        Selection {
            specialists,
            rationale,
            disposition: "routed",
        }
    }
}

/// Branch used for a non-web tool when no harness rule asks for review.
/// A route records a decision, so it is mutating. YOLO stands down.
/// Review does not. This book never sets review_required and never opens a pending dialog.
pub fn stands_down(permission_mode: &str, mutating: bool, review_required: bool) -> bool {
    if review_required {
        return false;
    }
    match permission_mode {
        "yolo" => true,
        "limited" => !mutating,
        _ => false,
    }
}

pub fn child_task(lane: &str) -> String {
    format!("Record the {lane} lane for this captured signal. The note is bookkeeping only.")
}

fn reason_for(lane: &str, signal: &Signal, words: &str, hint: &str, family: Option<&str>) -> Option<&'static str> {
    let method = signal.method.as_str();
    let raw_path = signal.signal_path.to_ascii_lowercase();
    let hit = match lane {
        "authn" => {
            any_phrase(words, &[
                "login", "logon", "logout", "signin", "signout", "signup", "register", "password", "passwd",
                "mfa", "otp", "oauth", "authenticate", "recovery", "forgot", "sign in", "sign out", "sign up",
                "forgot password", "reset password",
            ]) || any_phrase(hint, &["form", "basic", "password", "bearer", "credential", "credentials"])
        }
        "authz" => any_phrase(words, &[
            "admin", "role", "roles", "permission", "permissions", "acl", "privilege", "privileges", "rbac", "policy",
        ]),
        "session" => {
            any_phrase(words, &["session", "sessions", "cookie", "cookies", "jwt", "refresh", "logout"])
                || any_phrase(hint, &["cookie", "session", "jwt", "bearer"])
        }
        "injection" => {
            (family.is_some() && matches!(method, "POST" | "PUT" | "PATCH"))
                || any_phrase(words, &["search", "filter", "graphql", "xmlrpc", "template", "query"])
        }
        "business-logic" => any_phrase(words, &[
            "checkout", "cart", "order", "orders", "payment", "price", "coupon", "transfer", "invoice", "refund",
            "booking", "subscription", "quota", "workflow",
        ]),
        "idor" => object_id(&signal.signal_path) || any_phrase(words, &["another user", "other user", "object id", "idor"]),
        "ssrf" => any_phrase(words, &[
            "fetch", "proxy", "webhook", "redirect", "preview", "outbound", "remote url", "callback url",
        ]),
        "misconfig" => {
            matches!(method, "TRACE" | "OPTIONS")
                || any_phrase(words, &["debug", "cors", "actuator", "swagger", "openapi", "metrics", "phpinfo"])
                || raw_path.contains("/.env")
                || raw_path.contains("/.git")
                || raw_path.contains("/server-status")
                || raw_path.contains(".bak")
                || raw_path.contains("/robots.txt")
                || raw_path.contains("/crossdomain.xml")
                || raw_path.contains("/security.txt")
                || raw_path.contains("/.well-known")
        }
        "file" => {
            any_phrase(words, &[
                "upload", "download", "attachment", "attachments", "export", "document", "documents", "avatar",
            ]) || content_is_file(&signal.content_type)
        }
        "input-validation" => {
            !signal.content_type.is_empty()
                || any_phrase(words, &[
                    "input", "parameter", "parameters", "field", "fields", "schema", "validation", "validate",
                ])
        }
        "llm" => any_phrase(words, &[
            "chat", "chats", "completion", "completions", "prompt", "prompts", "embedding", "embeddings",
            "assistant", "rag", "inference", "language model",
        ]),
        _ => false,
    };
    if !hit {
        return None;
    }
    Some(match lane {
        "authn" => "the signal names a sign-in or account step",
        "authz" => "the signal names a privilege or role boundary",
        "session" => "the signal names a session or cookie",
        "injection" => "the signal carries a structured body or a query field",
        "business-logic" => "the signal names a workflow step",
        "idor" => "the path names an object identifier",
        "ssrf" => "the signal names an outbound fetch or redirect",
        "misconfig" => "the signal names server configuration or an unusual method",
        "file" => "the signal names a file transfer",
        "input-validation" => "the signal carries a body or a declared input",
        "llm" => "the signal names a model or prompt exchange",
        _ => "catalog lane",
    })
}

fn body_family(content_type: &str) -> Option<&'static str> {
    let value = content_type.split(';').next().unwrap_or(content_type).trim();
    if value.is_empty() {
        return None;
    }
    let value = value.to_ascii_lowercase();
    if value.contains("json") {
        Some("json")
    } else if value.contains("xml") {
        Some("xml")
    } else if value.contains("graphql") {
        Some("graphql")
    } else if value.contains("multipart") {
        Some("multipart")
    } else if value.contains("form") {
        Some("form")
    } else {
        None
    }
}

fn content_is_file(content_type: &str) -> bool {
    let value = content_type.to_ascii_lowercase();
    value.contains("multipart/") || value.contains("octet-stream") || value.contains("image/") || value.contains("application/pdf")
}

fn object_id(path: &str) -> bool {
    let (head, query) = path.split_once('?').map(|(head, query)| (head, query.split('#').next().unwrap_or(query))).unwrap_or((path, ""));
    if head.split('/').any(|segment| {
        let segment = segment.split('#').next().unwrap_or(segment);
        !segment.is_empty() && (segment.bytes().all(|byte| byte.is_ascii_digit()) || is_uuid(segment))
    }) {
        return true;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = key.to_ascii_lowercase();
        if matches!(key.as_str(), "id" | "user" | "user_id" | "userid" | "account" | "account_id" | "order_id" | "doc" | "document")
            && !value.is_empty()
            && (value.bytes().all(|byte| byte.is_ascii_digit()) || is_uuid(value))
        {
            return true;
        }
    }
    false
}

fn is_uuid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts.iter().all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn norm(value: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            if gap && !out.is_empty() {
                out.push(' ');
            }
            out.push(ch.to_ascii_lowercase());
            gap = false;
        } else {
            gap = true;
        }
    }
    out
}

fn any_phrase(hay: &str, phrases: &[&str]) -> bool {
    if hay.is_empty() {
        return false;
    }
    let padded = format!(" {hay} ");
    phrases.iter().any(|phrase| padded.contains(&format!(" {phrase} ")))
}

fn clean_method(method: &str) -> Result<String, String> {
    let method = method.trim();
    if method.is_empty() {
        return Ok(String::new());
    }
    if method.len() > 16 || method.chars().any(|ch| ch.is_control()) {
        return Err("method must be a short HTTP method.".into());
    }
    let upper = method.to_ascii_uppercase();
    if !METHODS.contains(&upper.as_str()) {
        return Err("method must be a standard HTTP method.".into());
    }
    Ok(upper)
}

fn clean_path(path: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.len() > MAX_PATH {
        return Err(format!("signal_path must contain 1–{MAX_PATH} bytes."));
    }
    if !path.starts_with('/') {
        return Err("signal_path must start with /.".into());
    }
    if path.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("signal_path must be a single path.".into());
    }
    Ok(path.to_string())
}

fn clean_type(content_type: &str) -> Result<String, String> {
    let content_type = content_type.trim();
    if content_type.is_empty() {
        return Ok(String::new());
    }
    if content_type.len() > MAX_TYPE || content_type.chars().any(|ch| ch.is_control()) {
        return Err(format!("content_type must contain 1–{MAX_TYPE} bytes."));
    }
    Ok(content_type.to_ascii_lowercase())
}

fn clean_text(label: &str, value: &str, max: usize, keep_case: bool) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > max || value.chars().any(|ch| ch == '\0' || (ch.is_control() && ch != '\n' && ch != '\t')) {
        return Err(format!("{label} must contain 1–{max} bytes."));
    }
    if keep_case {
        Ok(value.to_string())
    } else {
        Ok(value.to_ascii_lowercase())
    }
}

fn clean_note(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_NOTE || value.chars().any(|ch| ch.is_control()) {
        return Err(format!("note text must contain 1–{MAX_NOTE} bytes."));
    }
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login() -> Signal {
        Signal::try_new(
            "sign-in form",
            "POST",
            "/login",
            "application/x-www-form-urlencoded",
            "form",
        )
        .unwrap()
    }

    fn names(selection: &Selection) -> Vec<&str> {
        selection.specialists.clone()
    }

    #[test]
    fn known_signal_maps_to_expected_specialists() {
        let login = classify(&login());
        assert_eq!(login.disposition, "routed");
        assert_eq!(names(&login), vec!["authn", "injection", "input-validation"]);
        assert_eq!(login.rationale.len(), login.specialists.len());
        for (lane, line) in login.specialists.iter().zip(login.rationale.iter()) {
            assert!(line.starts_with(&format!("{lane}: ")), "{line}");
            let lower = line.to_ascii_lowercase();
            assert!(!lower.contains("payload") && !lower.contains("exploit"), "{line}");
        }

        let orders = Signal::try_new("", "GET", "/api/orders/42", "", "cookie").unwrap();
        let orders = classify(&orders);
        assert_eq!(names(&orders), vec!["session", "business-logic", "idor"]);

        let chat = Signal::try_new("user prompt", "POST", "/v1/chat/completions", "application/json", "").unwrap();
        let chat = classify(&chat);
        assert_eq!(names(&chat), vec!["injection", "input-validation", "llm"]);

        let described = Signal::try_new("the login form keeps a session cookie", "", "", "", "").unwrap();
        let described = classify(&described);
        assert_eq!(names(&described), vec!["authn", "session"]);
    }

    #[test]
    fn unknown_signal_stays_empty_explore() {
        let blank = Signal::try_new("", "", "", "", "").unwrap();
        let blank = classify(&blank);
        assert!(blank.specialists.is_empty());
        assert_eq!(blank.disposition, "explore");
        assert_eq!(blank.rationale, vec!["explore: no catalog lane matched this signal".to_string()]);

        let page = Signal::try_new("company history page", "GET", "/about", "", "").unwrap();
        let page = classify(&page);
        assert!(page.specialists.is_empty());
        assert_eq!(page.disposition, "explore");

        let mut book = Book::new();
        let outcome = book.route(&Signal::try_new("company history page", "GET", "/about", "", "").unwrap(), true).unwrap();
        assert!(outcome.specialists.is_empty());
        assert_eq!(outcome.disposition, "explore");
        assert_eq!(outcome.children_added, 0);
        assert!(book.children.is_empty());
        assert!(book.checklist.iter().all(|item| item.status == CheckStatus::Open));
        assert_eq!(book.counts(), (0, 0, LANES.len()));
        assert_eq!(book.decisions.len(), 1);
        assert_eq!(book.decisions[0].disposition, "explore");
    }

    #[test]
    fn coverage_checklist_advances() {
        let mut book = Book::new();
        assert_eq!(book.checklist.len(), LANES.len());
        assert_eq!(book.counts(), (0, 0, LANES.len()));

        let outcome = book.route(&login(), true).unwrap();
        assert_eq!(outcome.specialists, vec!["authn", "injection", "input-validation"]);
        assert_eq!(outcome.children_added, 3);
        assert_eq!(book.children.len(), 3);
        for (note, lane) in book.children.iter().zip(outcome.specialists.iter()) {
            assert_eq!(note.lane, *lane);
            assert_eq!(note.status, "recorded");
            assert_eq!(note.decision_id, outcome.id);
            assert!(note.task.contains("bookkeeping"));
            assert!(!note.task.to_ascii_lowercase().contains("payload"));
        }
        assert_eq!(book.counts(), (3, 0, LANES.len() - 3));
        for item in &book.checklist {
            let routed = outcome.specialists.iter().any(|lane| lane == item.lane);
            assert_eq!(item.status == CheckStatus::Routed, routed, "{}", item.lane);
        }

        book.note("ssrf", "No outbound address on this captured call.").unwrap();
        let ssrf = book.checklist.iter().find(|item| item.lane == "ssrf").unwrap();
        assert_eq!(ssrf.status, CheckStatus::Noted);
        assert_eq!(ssrf.notes, 1);
        assert_eq!(book.counts(), (3, 1, LANES.len() - 4));

        book.note("authn", "Sign-in lane already selected.").unwrap();
        let authn = book.checklist.iter().find(|item| item.lane == "authn").unwrap();
        assert_eq!(authn.status, CheckStatus::Routed);
        assert_eq!(authn.notes, 1);
        assert_eq!(book.counts(), (3, 1, LANES.len() - 4));

        let before = book.counts();
        let explore = book.route(&Signal::try_new("company history page", "GET", "/about", "", "").unwrap(), true).unwrap();
        assert_eq!(explore.disposition, "explore");
        assert_eq!(book.counts(), before);
        assert!(book.note("not-a-lane", "no such lane").is_err());
        assert_eq!(book.counts(), before);
    }

    #[test]
    fn yolo_stands_down() {
        let mut book = Book::new();
        let outcome = book.route(&login(), false).unwrap();
        assert!(outcome.mutating);
        assert!(!outcome.pending);
        assert!(!outcome.review_required);
        assert_eq!(book.decisions.len(), 1);
        assert!(book.children.is_empty());
        // permissions::stands_down returns true for this mutating call when
        // permission_mode is yolo and no harness rule sets review_required.
        // The book never creates a pending dialog.
        assert!(stands_down("yolo", outcome.mutating, outcome.review_required));
        assert!(!stands_down("review", outcome.mutating, outcome.review_required));
        assert!(!stands_down("limited", outcome.mutating, outcome.review_required));
        assert!(stands_down("limited", false, false));
        assert!(!stands_down("yolo", true, true));
    }
}
