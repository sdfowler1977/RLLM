//! Time bounds for an allow. An expired bound does not match.

pub const MAX_GRANTS: usize = 64;
pub const MAX_TOOL: usize = 64;
pub const MAX_TARGET: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub tool: String,
    pub target: String,
    pub until: u64,
}

impl Grant {
    pub fn live(&self, now: u64) -> bool {
        self.until > now
    }
}

pub fn bounded_name(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'/' && byte != b'\\')
}

pub fn bounded_target(value: &str) -> bool {
    value.len() <= MAX_TARGET && !value.chars().any(char::is_control)
}

/// `*` matches every tool. A specific name matches that tool only.
pub fn tool_matches(grant_tool: &str, tool: &str) -> bool {
    grant_tool == "*" || grant_tool.eq_ignore_ascii_case(tool)
}

/// An empty target matches any argument. A set target must equal a field or
/// be a path or host prefix of one.
pub fn target_matches(target: &str, fields: &[&str]) -> bool {
    if target.is_empty() {
        return true;
    }
    let want = target.to_ascii_lowercase();
    fields.iter().any(|field| {
        let have = field.to_ascii_lowercase();
        if have.is_empty() {
            return false;
        }
        if have == want {
            return true;
        }
        have.starts_with(&want)
            && {
                let rest = &have[want.len()..];
                want.ends_with('/') || want.ends_with(':') || rest.starts_with('/') || rest.starts_with(':')
            }
    })
}

pub fn covering<'a>(grants: &'a [Grant], tool: &str, fields: &[&str], now: u64) -> Option<&'a Grant> {
    grants.iter().filter(|grant| grant.live(now) && tool_matches(&grant.tool, tool) && target_matches(&grant.target, fields)).max_by_key(|grant| grant.until)
}
