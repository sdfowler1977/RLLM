//! Typed authoring book for skill files, server entries, custom tools, and a
//! federated catalog.
//!
//! The model performs no I/O. It does not open a socket, spawn a process, or
//! read a file. Callers convert stored state into this book and write the book
//! back. Secret values are rejected. A secret is stored only as a reference name.

pub const MAX_PATH: usize = 128;
pub const MAX_BODY: usize = 8192;
pub const MAX_FILES: usize = 64;
pub const MAX_HISTORY: usize = 256;
pub const MAX_SERVERS: usize = 32;
pub const MAX_CHANGES: usize = 256;
pub const MAX_ALLOW: usize = 64;
pub const MAX_LISTED: usize = 128;
pub const MAX_CUSTOM: usize = 32;
pub const MAX_PARAMS: usize = 16;
pub const MAX_STEPS: usize = 16;
pub const MAX_ARGS: usize = 16;
pub const MAX_TEXT: usize = 512;
pub const MAX_TEMPLATE: usize = 1024;
pub const MAX_ARG_VALUE: usize = 1024;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillFile {
    pub path: String,
    pub body: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillHist {
    pub path: String,
    pub body: String,
    pub digest: String,
    pub prior: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerDraft {
    pub name: String,
    pub transport: String,
    pub endpoint: String,
    pub allow: Vec<String>,
    pub tools: Vec<String>,
    pub secret_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerEntry {
    pub name: String,
    pub transport: String,
    pub endpoint: String,
    pub allow: Vec<String>,
    pub tools: Vec<String>,
    pub secret_ref: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub name: String,
    pub kind: String,
    pub digest: String,
    pub prior: String,
    pub secret_ref: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamKind {
    String,
    Number,
    Boolean,
}

impl ParamKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Number => "number",
            Self::Boolean => "boolean",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "string" => Some(Self::String),
            "number" => Some(Self::Number),
            "boolean" => Some(Self::Boolean),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub kind: ParamKind,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub tool: String,
    pub args: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomDraft {
    pub name: String,
    pub description: String,
    pub params: Vec<Param>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomTool {
    pub name: String,
    pub description: String,
    pub params: Vec<Param>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedCall {
    pub tool: String,
    pub args: Vec<(String, String)>,
    pub reenter: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerView {
    pub name: String,
    pub allow: Vec<String>,
    pub tools: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qualified {
    pub id: String,
    pub server: String,
    pub tool: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub server: String,
    pub tool: String,
    pub qualified: String,
    pub reenter_mcp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Book {
    pub files: Vec<SkillFile>,
    pub history: Vec<SkillHist>,
    pub servers: Vec<ServerEntry>,
    pub changes: Vec<Change>,
    pub customs: Vec<CustomTool>,
}

fn digest_bytes(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let blocks = (bytes.len() + 9 + 63) / 64;
    for block in 0..blocks {
        let mut data = [0u8; 64];
        for (i, byte) in data.iter_mut().enumerate() {
            let index = block * 64 + i;
            *byte = if index < bytes.len() {
                bytes[index]
            } else if index == bytes.len() {
                0x80
            } else if index >= blocks * 64 - 8 {
                ((bytes.len() as u64 * 8) >> ((blocks * 64 - 1 - index) * 8)) as u8
            } else {
                0
            };
        }
        let mut words = [0u32; 64];
        for i in 0..16 {
            words[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = words[i - 15].rotate_right(7) ^ words[i - 15].rotate_right(18) ^ (words[i - 15] >> 3);
            let s1 = words[i - 2].rotate_right(17) ^ words[i - 2].rotate_right(19) ^ (words[i - 2] >> 10);
            words[i] = words[i - 16].wrapping_add(s0).wrapping_add(words[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x] = h;
        for i in 0..64 {
            let t1 = x
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(words[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (i, value) in [a, b, c, d, e, f, g, x].iter().enumerate() {
            h[i] = h[i].wrapping_add(*value);
        }
    }
    h.iter().map(|value| format!("{value:08x}")).collect()
}

fn skill_digest(path: &str, body: &str) -> String {
    digest_bytes(format!("{path}\n{body}").as_bytes())
}

fn server_digest(draft: &ServerDraft) -> String {
    let allow = draft.allow.join(",");
    let tools = draft.tools.join(",");
    digest_bytes(
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            draft.name, draft.transport, draft.endpoint, allow, tools, draft.secret_ref
        )
        .as_bytes(),
    )
}

fn ident(value: &str, max: usize, kind: &str) -> Result<String, String> {
    if value.len() < 1 || value.len() > max {
        return Err(format!("{kind} must contain 1–{max} bytes"));
    }
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err(format!("{kind} must contain 1–{max} bytes"));
    };
    if !first.is_ascii_lowercase() {
        return Err(format!("{kind} must start with a lowercase letter"));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err(format!("{kind} uses only lowercase letters, digits, '_' and '-'"));
    }
    Ok(value.to_string())
}

fn param_name(value: &str) -> Result<String, String> {
    if value.len() < 1 || value.len() > 32 {
        return Err("parameter name must contain 1–32 bytes".into());
    }
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err("parameter name must contain 1–32 bytes".into());
    };
    if !first.is_ascii_lowercase() || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Err("parameter name uses only lowercase letters, digits and '_'".into());
    }
    Ok(value.to_string())
}

fn tool_name(value: &str) -> Result<String, String> {
    if value.len() < 1 || value.len() > 128 || value.contains('\0') {
        return Err("tool name must contain 1–128 bytes".into());
    }
    if value.starts_with('.') || value.ends_with('.') || value.contains("..") {
        return Err("tool name is not a usable identifier".into());
    }
    if !value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return Err("tool name uses only letters, digits, '_', '-' and '.'".into());
    }
    Ok(value.to_string())
}

/// Relative skill path. Absolute paths and `..` segments are refused.
pub fn skill_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_PATH || raw.contains('\0') {
        return Err(format!("skill path must contain 1–{MAX_PATH} bytes"));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains(':') {
        return Err("absolute skill paths are refused".into());
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err("absolute skill paths are refused".into());
    }
    let mut parts = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("skill path traversal is refused".into());
        }
        if part.starts_with('.') {
            return Err("skill path traversal is refused".into());
        }
        if !part.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Err("skill path uses only letters, digits, '.', '_' and '-'".into());
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err("skill path traversal is refused".into());
    }
    Ok(parts.join("/"))
}

pub fn skill_body(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_BODY || raw.contains('\0') {
        return Err(format!("skill body must contain 1–{MAX_BODY} bytes"));
    }
    Ok(raw.to_string())
}

fn looks_like_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.contains("bearer ")
        || lower.starts_with("sk-")
        || lower.contains("sk_live")
        || lower.contains("token=")
        || lower.contains("-----begin")
    {
        return true;
    }
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    compact.len() >= 32 && compact.chars().all(|c| c.is_ascii_alphanumeric())
}

pub fn secret_ref(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Ok(String::new());
    }
    if looks_like_secret(name) {
        return Err("a secret is stored by reference name only".into());
    }
    ident(name, 64, "secret reference")
}

fn bounded_text(raw: &str, max: usize, kind: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(format!("{kind} must contain 1–{max} bytes"));
    }
    if looks_like_secret(value) {
        return Err(format!("{kind} refuses secret material"));
    }
    Ok(value.to_string())
}

fn http_endpoint(raw: &str) -> Result<String, String> {
    if raw.len() > 256 || looks_like_secret(raw) {
        return Err("endpoint refuses secret material".into());
    }
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| "http transport requires an http or https endpoint".to_string())?;
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains(' ')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('\\')
        || rest.contains('\0')
    {
        return Err("endpoint refuses user info, queries, and secret material".into());
    }
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("endpoint host is refused".into());
    }
    Ok(raw.to_string())
}

fn stdio_endpoint(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 128 || looks_like_secret(raw) {
        return Err("stdio endpoint must be a relative command name".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains(':') {
        return Err("stdio endpoint must be a relative command name".into());
    }
    if raw.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
        return Err("stdio endpoint traversal is refused".into());
    }
    if !raw.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.')) {
        return Err("stdio endpoint uses only letters, digits, '/', '_', '-' and '.'".into());
    }
    Ok(raw.to_string())
}

fn name_list(values: &[String], max: usize, kind: &str) -> Result<Vec<String>, String> {
    if values.len() > max {
        return Err(format!("{kind} holds at most {max} names"));
    }
    let mut out = Vec::new();
    for value in values {
        let name = tool_name(value)?;
        if out.iter().any(|existing: &String| existing == &name) {
            return Err(format!("duplicate {kind} name {name}"));
        }
        out.push(name);
    }
    Ok(out)
}

pub fn check_server(draft: &ServerDraft) -> Result<ServerDraft, String> {
    let name = ident(&draft.name, 32, "server name")?;
    let transport = match draft.transport.as_str() {
        "http" | "stdio" => draft.transport.clone(),
        _ => return Err("transport must be http or stdio".into()),
    };
    let endpoint = if transport == "http" {
        http_endpoint(&draft.endpoint)?
    } else {
        stdio_endpoint(&draft.endpoint)?
    };
    let allow = name_list(&draft.allow, MAX_ALLOW, "allowlist")?;
    let tools = name_list(&draft.tools, MAX_LISTED, "tool list")?;
    let secret_ref = secret_ref(&draft.secret_ref)?;
    for field in [&name, &endpoint, &secret_ref] {
        if looks_like_secret(field) {
            return Err("a secret is stored by reference name only".into());
        }
    }
    Ok(ServerDraft { name, transport, endpoint, allow, tools, secret_ref })
}

fn placeholders(template: &str) -> Result<Vec<String>, String> {
    if template.len() > MAX_TEMPLATE || template.contains('\0') {
        return Err(format!("template must contain at most {MAX_TEMPLATE} bytes"));
    }
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("template has an unclosed parameter".into());
        };
        let name = param_name(&after[..end])?;
        if !names.iter().any(|existing: &String| existing == &name) {
            names.push(name);
        }
        rest = &after[end + 2..];
    }
    Ok(names)
}

pub fn substitute(template: &str, values: &[(String, String)]) -> Result<String, String> {
    if template.len() > MAX_TEMPLATE || template.contains('\0') {
        return Err(format!("template must contain at most {MAX_TEMPLATE} bytes"));
    }
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("template has an unclosed parameter".into());
        };
        let name = param_name(&after[..end])?;
        let Some((_, value)) = values.iter().find(|(key, _)| key == &name) else {
            return Err(format!("missing parameter {name}"));
        };
        out.push_str(value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    if out.len() > MAX_ARG_VALUE {
        return Err(format!("substituted value exceeds {MAX_ARG_VALUE} bytes"));
    }
    Ok(out)
}

fn check_arg_value(kind: ParamKind, value: &str) -> Result<(), String> {
    if value.len() > MAX_ARG_VALUE || value.contains('\0') {
        return Err(format!("parameter value must contain at most {MAX_ARG_VALUE} bytes"));
    }
    match kind {
        ParamKind::String => Ok(()),
        ParamKind::Number => {
            let digits = value.strip_prefix('-').unwrap_or(value);
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                Err("number parameter must be an integer".into())
            } else {
                Ok(())
            }
        }
        ParamKind::Boolean => {
            if value == "true" || value == "false" {
                Ok(())
            } else {
                Err("boolean parameter must be true or false".into())
            }
        }
    }
}

/// Refuse unknown tools and any step that calls authoring or another custom tool.
pub fn validate_custom(draft: &CustomDraft, known: &[&str], custom_names: &[&str]) -> Result<CustomDraft, String> {
    let name = ident(&draft.name, 32, "custom tool name")?;
    if known.iter().any(|tool| *tool == name) || name == "authoring" {
        return Err("custom tool name collides with an existing tool".into());
    }
    let description = bounded_text(&draft.description, MAX_TEXT, "description")?;
    if draft.params.is_empty() || draft.params.len() > MAX_PARAMS {
        return Err(format!("custom tool needs 1–{MAX_PARAMS} parameters"));
    }
    if draft.steps.is_empty() || draft.steps.len() > MAX_STEPS {
        return Err(format!("custom tool needs 1–{MAX_STEPS} steps"));
    }
    let mut params = Vec::new();
    for param in &draft.params {
        let param_name = param_name(&param.name)?;
        if params.iter().any(|existing: &Param| existing.name == param_name) {
            return Err(format!("duplicate parameter {param_name}"));
        }
        params.push(Param { name: param_name, kind: param.kind, required: param.required });
    }
    let mut steps = Vec::new();
    for step in &draft.steps {
        let tool = tool_name(&step.tool)?;
        if tool == name || tool == "authoring" || custom_names.iter().any(|custom| *custom == tool) {
            return Err("custom tool recursion is refused".into());
        }
        if !known.iter().any(|known_tool| *known_tool == tool) {
            return Err(format!("unknown tool {tool}"));
        }
        if step.args.len() > MAX_ARGS {
            return Err(format!("a step holds at most {MAX_ARGS} arguments"));
        }
        let mut args = Vec::new();
        for (key, template) in &step.args {
            let key = param_name(key)?;
            if args.iter().any(|(existing, _): &(String, String)| existing == &key) {
                return Err(format!("duplicate argument {key}"));
            }
            for placeholder in placeholders(template)? {
                if !params.iter().any(|param| param.name == placeholder) {
                    return Err(format!("template uses unknown parameter {placeholder}"));
                }
            }
            args.push((key, template.clone()));
        }
        steps.push(Step { tool, args });
    }
    Ok(CustomDraft { name, description, params, steps })
}

fn permitted(view: &ServerView, tool: &str) -> bool {
    if !view.allow.iter().any(|allowed| allowed == tool) {
        return false;
    }
    view.tools.is_empty() || view.tools.iter().any(|listed| listed == tool)
}

pub fn merge(servers: &[ServerView]) -> Result<Vec<Qualified>, String> {
    let mut names = Vec::new();
    let mut catalog = Vec::new();
    for server in servers {
        let name = ident(&server.name, 32, "server name")?;
        if names.iter().any(|existing: &String| existing == &name) {
            return Err(format!("duplicate server {name}"));
        }
        names.push(name.clone());
        let allow = name_list(&server.allow, MAX_ALLOW, "allowlist")?;
        let tools = name_list(&server.tools, MAX_LISTED, "tool list")?;
        let view = ServerView { name: name.clone(), allow, tools };
        let mut visible: Vec<String> = if view.tools.is_empty() {
            view.allow.clone()
        } else {
            view.tools.iter().filter(|tool| view.allow.iter().any(|allowed| allowed == *tool)).cloned().collect()
        };
        visible.sort();
        visible.dedup();
        for tool in visible {
            let id = format!("{name}.{tool}");
            if catalog.iter().any(|row: &Qualified| row.id == id) {
                return Err(format!("qualified name {id} collides"));
            }
            catalog.push(Qualified { id, server: name.clone(), tool });
        }
    }
    catalog.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(catalog)
}

pub fn resolve(servers: &[ServerView], catalog: &[Qualified], name: &str) -> Result<Qualified, String> {
    if name.is_empty() || name.len() > 160 || name.contains('\0') || name.contains(' ') {
        return Err("qualified tool name is refused".into());
    }
    if let Some(found) = catalog.iter().find(|row| row.id == name) {
        return Ok(found.clone());
    }
    if let Some((server, tool)) = name.split_once('.') {
        if let Some(view) = servers.iter().find(|view| view.name == server) {
            if permitted(view, tool) {
                return Ok(Qualified { id: format!("{server}.{tool}"), server: server.to_string(), tool: tool.to_string() });
            }
            return Err(format!("{name} is outside the server allowlist"));
        }
    }
    let local: Vec<&Qualified> = catalog.iter().filter(|row| row.tool == name).collect();
    if local.len() > 1 {
        return Err(format!("tool name {name} is ambiguous across servers; use a server.tool name"));
    }
    if local.len() == 1 {
        return Err(format!("use the namespaced name {}", local[0].id));
    }
    Err(format!("{name} is outside the server allowlist"))
}

pub fn route(servers: &[ServerView], name: &str) -> Result<Route, String> {
    let catalog = merge(servers)?;
    let found = resolve(servers, &catalog, name)?;
    let Some(view) = servers.iter().find(|server| server.name == found.server) else {
        return Err(format!("{} is outside the server allowlist", found.id));
    };
    if !permitted(view, &found.tool) {
        return Err(format!("{} is outside the server allowlist", found.id));
    }
    Ok(Route {
        server: found.server,
        tool: found.tool,
        qualified: found.id,
        reenter_mcp: true,
    })
}

impl Book {
    pub fn file(&self, path: &str) -> Option<&SkillFile> {
        self.files.iter().find(|file| file.path == path)
    }

    pub fn server(&self, name: &str) -> Option<&ServerEntry> {
        self.servers.iter().find(|server| server.name == name)
    }

    fn push_skill(&mut self, path: String, body: String, prior: String) -> Result<SkillFile, String> {
        if self.history.len() >= MAX_HISTORY {
            return Err(format!("skill history holds its maximum of {MAX_HISTORY} records"));
        }
        let digest = skill_digest(&path, &body);
        self.history.push(SkillHist { path: path.clone(), body: body.clone(), digest: digest.clone(), prior });
        let file = SkillFile { path: path.clone(), body, digest };
        if let Some(existing) = self.files.iter_mut().find(|row| row.path == path) {
            *existing = file.clone();
        } else {
            if self.files.len() >= MAX_FILES {
                self.history.pop();
                return Err(format!("the skill library holds its maximum of {MAX_FILES} files"));
            }
            self.files.push(file.clone());
        }
        Ok(file)
    }

    pub fn create_skill(&mut self, path: &str, body: &str) -> Result<SkillFile, String> {
        let path = skill_path(path)?;
        let body = skill_body(body)?;
        if self.files.iter().any(|file| file.path == path) {
            return Err("a skill file already uses that path".into());
        }
        self.push_skill(path, body, GENESIS.to_string())
    }

    pub fn update_skill(&mut self, path: &str, body: &str) -> Result<SkillFile, String> {
        let path = skill_path(path)?;
        let body = skill_body(body)?;
        let Some(current) = self.files.iter().find(|file| file.path == path) else {
            return Err("create the skill file before updating it".into());
        };
        if current.body == body {
            return Err("the skill update does not change the file".into());
        }
        let prior = current.digest.clone();
        self.push_skill(path, body, prior)
    }

    pub fn rollback_skill(&mut self, path: &str, digest: &str) -> Result<SkillFile, String> {
        let path = skill_path(path)?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("rollback needs the digest of a retained skill record".into());
        }
        let Some(current) = self.files.iter().find(|file| file.path == path) else {
            return Err("create the skill file before rolling it back".into());
        };
        if current.digest == digest {
            return Err("that skill record is already current".into());
        }
        let Some(record) = self.history.iter().find(|row| row.path == path && row.digest == digest) else {
            return Err("no retained skill record has that digest".into());
        };
        let body = record.body.clone();
        let prior = current.digest.clone();
        self.push_skill(path, body, prior)
    }

    fn push_server(&mut self, draft: ServerDraft, kind: &str, prior: String) -> Result<ServerEntry, String> {
        if self.changes.len() >= MAX_CHANGES {
            return Err(format!("server history holds its maximum of {MAX_CHANGES} records"));
        }
        let digest = server_digest(&draft);
        let entry = ServerEntry {
            name: draft.name.clone(),
            transport: draft.transport,
            endpoint: draft.endpoint,
            allow: draft.allow,
            tools: draft.tools,
            secret_ref: draft.secret_ref.clone(),
            digest: digest.clone(),
        };
        self.changes.push(Change {
            name: draft.name.clone(),
            kind: kind.to_string(),
            digest,
            prior,
            secret_ref: draft.secret_ref,
        });
        if let Some(existing) = self.servers.iter_mut().find(|server| server.name == entry.name) {
            *existing = entry.clone();
        } else {
            if self.servers.len() >= MAX_SERVERS {
                self.changes.pop();
                return Err(format!("server entries hold a maximum of {MAX_SERVERS}"));
            }
            self.servers.push(entry.clone());
        }
        Ok(entry)
    }

    pub fn create_server(&mut self, draft: ServerDraft) -> Result<ServerEntry, String> {
        let draft = check_server(&draft)?;
        if self.servers.iter().any(|server| server.name == draft.name) {
            return Err("a server entry already uses that name".into());
        }
        self.push_server(draft, "created", GENESIS.to_string())
    }

    pub fn update_server(&mut self, draft: ServerDraft) -> Result<ServerEntry, String> {
        let draft = check_server(&draft)?;
        let Some(current) = self.servers.iter().find(|server| server.name == draft.name) else {
            return Err("create the server entry before updating it".into());
        };
        let next = server_digest(&draft);
        if current.digest == next {
            return Err("the server update does not change the entry".into());
        }
        let prior = current.digest.clone();
        self.push_server(draft, "updated", prior)
    }

    /// Text export of server entries and change records. Reference names only.
    pub fn export_servers(&self) -> String {
        let mut lines = Vec::new();
        for server in &self.servers {
            lines.push(format!(
                "name={} transport={} endpoint={} allow={} tools={} secret_ref={}",
                server.name,
                server.transport,
                server.endpoint,
                server.allow.join(","),
                server.tools.join(","),
                server.secret_ref
            ));
        }
        for change in &self.changes {
            lines.push(format!(
                "change name={} kind={} digest={} prior={} secret_ref={}",
                change.name, change.kind, change.digest, change.prior, change.secret_ref
            ));
        }
        lines.join("\n")
    }

    pub fn create_custom(&mut self, draft: CustomDraft, known: &[&str]) -> Result<CustomTool, String> {
        let names: Vec<&str> = self.customs.iter().map(|tool| tool.name.as_str()).collect();
        let draft = validate_custom(&draft, known, &names)?;
        if self.customs.iter().any(|tool| tool.name == draft.name) {
            return Err("a custom tool already uses that name".into());
        }
        if self.customs.len() >= MAX_CUSTOM {
            return Err(format!("custom tools hold a maximum of {MAX_CUSTOM}"));
        }
        let tool = CustomTool {
            name: draft.name,
            description: draft.description,
            params: draft.params,
            steps: draft.steps,
        };
        self.customs.push(tool.clone());
        Ok(tool)
    }

    pub fn update_custom(&mut self, draft: CustomDraft, known: &[&str]) -> Result<CustomTool, String> {
        let names: Vec<&str> = self
            .customs
            .iter()
            .filter(|tool| tool.name != draft.name)
            .map(|tool| tool.name.as_str())
            .collect();
        let draft = validate_custom(&draft, known, &names)?;
        let Some(existing) = self.customs.iter_mut().find(|tool| tool.name == draft.name) else {
            return Err("create the custom tool before updating it".into());
        };
        let tool = CustomTool {
            name: draft.name,
            description: draft.description,
            params: draft.params,
            steps: draft.steps,
        };
        if tool == *existing {
            return Err("the custom tool update does not change the definition".into());
        }
        *existing = tool.clone();
        Ok(tool)
    }

    pub fn run_custom(&self, name: &str, args: &[(String, String)], known: &[&str]) -> Result<Vec<ComposedCall>, String> {
        let Some(tool) = self.customs.iter().find(|tool| tool.name == name) else {
            return Err("no custom tool has that name".into());
        };
        let names: Vec<&str> = self.customs.iter().map(|tool| tool.name.as_str()).collect();
        validate_custom(
            &CustomDraft {
                name: tool.name.clone(),
                description: tool.description.clone(),
                params: tool.params.clone(),
                steps: tool.steps.clone(),
            },
            known,
            &names.into_iter().filter(|custom| *custom != name).collect::<Vec<_>>(),
        )?;
        for (key, _) in args {
            if !tool.params.iter().any(|param| param.name == *key) {
                return Err(format!("unknown parameter {key}"));
            }
        }
        for param in &tool.params {
            if let Some((_, value)) = args.iter().find(|(key, _)| key == &param.name) {
                check_arg_value(param.kind, value)?;
            } else if param.required {
                return Err(format!("missing parameter {}", param.name));
            }
        }
        let mut calls = Vec::new();
        for step in &tool.steps {
            let mut expanded = Vec::new();
            for (key, template) in &step.args {
                expanded.push((key.clone(), substitute(template, args)?));
            }
            calls.push(ComposedCall { tool: step.tool.clone(), args: expanded, reenter: true });
        }
        if calls.iter().any(|call| !call.reenter) {
            return Err("a composed call cannot skip the normal check".into());
        }
        Ok(calls)
    }

    pub fn views(&self) -> Vec<ServerView> {
        self.servers
            .iter()
            .map(|server| ServerView {
                name: server.name.clone(),
                allow: server.allow.clone(),
                tools: server.tools.clone(),
            })
            .collect()
    }

    pub fn catalog(&self) -> Result<Vec<Qualified>, String> {
        merge(&self.views())
    }

    pub fn route(&self, name: &str) -> Result<Route, String> {
        route(&self.views(), name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> &'static [&'static str] {
        &["read", "write", "list", "search", "mcp"]
    }

    #[test]
    fn skill_path_traversal_refused() {
        let mut book = Book::default();
        for path in ["../secret.md", "/etc/passwd", "a/../../b.md", "C:/note.md", "\\\\share\\note.md", "notes/../out.md"] {
            let error = book.create_skill(path, "body").unwrap_err();
            assert!(error.contains("refus") || error.contains("traversal") || error.contains("absolute"), "{path}: {error}");
        }
        assert!(book.files.is_empty());
        assert!(book.history.is_empty());
        let ok = book.create_skill("notes/check.md", "Look at the visible result.").unwrap();
        assert_eq!(ok.path, "notes/check.md");
        assert!(book.create_skill("notes/check.md", &"x".repeat(MAX_BODY + 1)).is_err());
        assert_eq!(book.files.len(), 1);
    }

    #[test]
    fn skill_update_keeps_history_and_rollback_restores() {
        let mut book = Book::default();
        let created = book.create_skill("notes/check.md", "one").unwrap();
        let updated = book.update_skill("notes/check.md", "two").unwrap();
        assert_ne!(created.digest, updated.digest);
        assert_eq!(book.history.len(), 2);
        assert_eq!(book.history[0].body, "one");
        assert_eq!(book.history[1].body, "two");
        assert_eq!(book.history[1].prior, created.digest);
        assert_eq!(book.file("notes/check.md").unwrap().body, "two");
        let saved = book.clone();
        assert!(book.rollback_skill("notes/check.md", "abcd").is_err());
        assert_eq!(book, saved);
        let restored = book.rollback_skill("notes/check.md", &created.digest).unwrap();
        assert_eq!(restored.body, "one");
        assert_eq!(book.file("notes/check.md").unwrap().body, "one");
        assert_eq!(book.history.len(), 3);
        assert_eq!(book.history[0].body, "one");
        assert_eq!(book.history[1].body, "two");
        assert_eq!(book.history[2].prior, updated.digest);
    }

    #[test]
    fn mcp_entry_stores_secret_by_reference_only() {
        let mut book = Book::default();
        let leaked = ServerDraft {
            name: "alpha".into(),
            transport: "http".into(),
            endpoint: "https://example.test/mcp".into(),
            allow: vec!["search".into()],
            tools: vec!["search".into()],
            secret_ref: "abcdefghijklmnopqrstuvwxyz012345".into(),
        };
        assert!(book.create_server(leaked).is_err());
        assert!(book.servers.is_empty());
        assert!(book.changes.is_empty());
        assert!(!book.export_servers().contains("abcdefghijklmnopqrstuvwxyz012345"));
        let stored = book
            .create_server(ServerDraft {
                name: "alpha".into(),
                transport: "http".into(),
                endpoint: "https://example.test/mcp".into(),
                allow: vec!["search".into()],
                tools: vec!["search".into()],
                secret_ref: "vault_token".into(),
            })
            .unwrap();
        assert_eq!(stored.secret_ref, "vault_token");
        assert_eq!(book.changes.len(), 1);
        assert_eq!(book.changes[0].kind, "created");
        assert_eq!(book.changes[0].secret_ref, "vault_token");
        let exported = book.export_servers();
        assert!(exported.contains("secret_ref=vault_token"));
        assert!(!exported.contains("abcdefghijklmnopqrstuvwxyz012345"));
        assert!(!format!("{book:?}").contains("abcdefghijklmnopqrstuvwxyz012345"));
        let endpoint_secret = ServerDraft {
            name: "beta".into(),
            transport: "http".into(),
            endpoint: "https://user:secret-material@example.test/mcp".into(),
            allow: vec!["search".into()],
            tools: vec![],
            secret_ref: String::new(),
        };
        assert!(book.create_server(endpoint_secret).is_err());
        assert!(book.server("beta").is_none());
    }

    fn draft(tool: &str) -> CustomDraft {
        CustomDraft {
            name: "note_reader".into(),
            description: "Read one note.".into(),
            params: vec![Param { name: "file".into(), kind: ParamKind::String, required: true }],
            steps: vec![Step { tool: tool.into(), args: vec![("path".into(), "{{file}}".into())] }],
        }
    }

    #[test]
    fn custom_tool_schema_validation_refuses_unknown_tools_and_recursion() {
        let mut book = Book::default();
        assert!(validate_custom(&draft("shell"), known(), &[]).unwrap_err().contains("unknown tool"));
        assert!(validate_custom(&draft("authoring"), known(), &[]).unwrap_err().contains("recursion"));
        let mut recursive = draft("read");
        recursive.steps[0].tool = "note_reader".into();
        assert!(validate_custom(&recursive, known(), &[]).unwrap_err().contains("recursion"));
        assert!(validate_custom(&draft("read"), known(), &[]).is_ok());
        let other = draft("list");
        assert!(validate_custom(&other, known(), &["list"]).unwrap_err().contains("recursion"));
        book.create_custom(draft("read"), known()).unwrap();
        assert_eq!(book.customs[0].steps[0].tool, "read");
        let again = draft("note_reader");
        assert!(validate_custom(&again, known(), &["note_reader"]).unwrap_err().contains("recursion"));
    }

    #[test]
    fn custom_tool_expansion_substitutes_parameters_and_preserves_per_call_review() {
        let mut book = Book::default();
        book.create_custom(
            CustomDraft {
                name: "save_note".into(),
                description: "Read a note and write a copy.".into(),
                params: vec![
                    Param { name: "file".into(), kind: ParamKind::String, required: true },
                    Param { name: "copy".into(), kind: ParamKind::String, required: true },
                ],
                steps: vec![
                    Step { tool: "read".into(), args: vec![("path".into(), "{{file}}".into())] },
                    Step {
                        tool: "write".into(),
                        args: vec![("path".into(), "{{copy}}".into()), ("content".into(), "copied {{file}}".into())],
                    },
                ],
            },
            known(),
        )
        .unwrap();
        let calls = book
            .run_custom(
                "save_note",
                &[("file".into(), "notes/a.md".into()), ("copy".into(), "notes/b.md".into())],
                known(),
            )
            .unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|call| call.reenter));
        assert_eq!(calls[0].tool, "read");
        assert_eq!(calls[0].args, vec![("path".into(), "notes/a.md".into())]);
        assert_eq!(calls[1].tool, "write");
        assert_eq!(
            calls[1].args,
            vec![("path".into(), "notes/b.md".into()), ("content".into(), "copied notes/a.md".into())]
        );
        assert!(book
            .run_custom("save_note", &[("file".into(), "notes/a.md".into()), ("extra".into(), "no".into())], known())
            .is_err());
    }

    fn views() -> Vec<ServerView> {
        vec![
            ServerView {
                name: "alpha".into(),
                allow: vec!["search".into()],
                tools: vec!["search".into(), "remove".into()],
            },
            ServerView {
                name: "beta".into(),
                allow: vec!["search".into(), "list".into()],
                tools: vec!["search".into(), "list".into()],
            },
        ]
    }

    #[test]
    fn federation_namespacing_resolves_collisions() {
        let servers = views();
        let catalog = merge(&servers).unwrap();
        let ids: Vec<&str> = catalog.iter().map(|row| row.id.as_str()).collect();
        assert!(ids.contains(&"alpha.search"));
        assert!(ids.contains(&"beta.search"));
        assert!(!ids.contains(&"search"));
        let alpha = route(&servers, "alpha.search").unwrap();
        assert_eq!(alpha.server, "alpha");
        assert_eq!(alpha.tool, "search");
        assert!(alpha.reenter_mcp);
        let beta = route(&servers, "beta.search").unwrap();
        assert_eq!(beta.server, "beta");
        let error = route(&servers, "search").unwrap_err();
        assert!(error.contains("ambiguous"), "{error}");
    }

    #[test]
    fn federation_honors_allowlist() {
        let servers = views();
        let catalog = merge(&servers).unwrap();
        assert!(!catalog.iter().any(|row| row.id == "alpha.remove"));
        assert!(catalog.iter().any(|row| row.id == "alpha.search"));
        let error = route(&servers, "alpha.remove").unwrap_err();
        assert!(error.contains("allowlist"), "{error}");
        assert!(route(&servers, "alpha.search").is_ok());
        let mut hidden = views();
        hidden[0].allow.clear();
        let catalog = merge(&hidden).unwrap();
        assert!(!catalog.iter().any(|row| row.server == "alpha"));
    }
}
