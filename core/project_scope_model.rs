//! Engagement scope the owner declared: targets, exclusions, notes, companies.
//!
//! The model performs no I/O. Device rows stay in the owned inventory. This
//! document only records what the owner allowed and which of those rows match.
//! A reader returns an error for a host outside the document. It does not ask.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_NAME: usize = 200;
pub const MAX_NOTES: usize = 2000;
pub const MAX_ENTRY: usize = 256;
pub const MAX_TARGETS: usize = 64;
pub const MAX_COMPANIES: usize = 32;
pub const MAX_LINES: usize = 64;
pub const MAX_CONSTRAINTS: usize = 16;
pub const MAX_CONSTRAINT: usize = 200;
pub const MAX_REASON: usize = 400;
pub const MAX_OWNED: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Constraint {
    pub kind: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPat {
    pub display: String,
    pub host: String,
    pub path: String,
    pub address: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub display: String,
    family: Family,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Family {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Locator {
    Host(HostPat),
    Net(Cidr),
}

impl Locator {
    pub fn display(&self) -> &str {
        match self {
            Self::Host(host) => &host.display,
            Self::Net(net) => &net.display,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Net(_) => "host",
            Self::Host(host) if !host.path.is_empty() => "endpoint",
            Self::Host(host) if host.address || !host.host.contains('.') => "host",
            Self::Host(_) => "http",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Company {
    pub name: String,
    pub reason: String,
    pub hosts: Vec<HostPat>,
    pub nets: Vec<Cidr>,
    pub keywords: Vec<String>,
}

impl Company {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for host in &self.hosts {
            lines.push(host.display.clone());
        }
        for net in &self.nets {
            lines.push(net.display.clone());
        }
        for word in &self.keywords {
            lines.push(format!("keyword:{word}"));
        }
        lines
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanyDraft {
    pub name: String,
    pub reason: String,
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeDraft {
    pub name: String,
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
    pub notes: String,
    pub strict: bool,
    pub noise: String,
    pub constraints: Vec<Constraint>,
    pub companies: Vec<CompanyDraft>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Engagement {
    pub name: String,
    pub targets: Vec<Locator>,
    pub exclude: Vec<Locator>,
    pub notes: String,
    pub strict: bool,
    pub noise: String,
    pub constraints: Vec<Constraint>,
    pub companies: Vec<Company>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredAsset {
    pub label: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeView {
    pub name: String,
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
    pub notes: String,
    pub strict: bool,
    pub noise: String,
    pub constraints: Vec<Constraint>,
    pub companies: Vec<Company>,
    pub asset_labels: Vec<String>,
}

enum Classed {
    Skip,
    Locator(Locator),
    Keyword(String),
}

pub fn read_only_action(action: &str) -> bool {
    matches!(action, "get" | "check" | "list_companies")
}

/// YOLO never prompts. Limited stands down for a read. Review does not.
/// This is the existing mode contract. It is not an extra approval step.
pub fn stands_down(permission_mode: &str, action: &str) -> bool {
    match permission_mode {
        "yolo" => true,
        "limited" => read_only_action(action),
        _ => false,
    }
}

pub fn prompts(permission_mode: &str, action: &str) -> bool {
    !stands_down(permission_mode, action)
}

pub fn engage(draft: ScopeDraft) -> Result<Engagement, String> {
    let name = bounded(&draft.name, MAX_NAME, "Project name")?;
    let notes = optional_text(&draft.notes, MAX_NOTES, "Project notes")?;
    let noise = noise_of(&draft.noise)?;
    if draft.targets.len() > MAX_TARGETS || draft.exclude.len() > MAX_TARGETS {
        return Err(format!("A project scope holds at most {MAX_TARGETS} targets and {MAX_TARGETS} exclusions"));
    }
    if draft.companies.len() > MAX_COMPANIES {
        return Err(format!("A project scope holds at most {MAX_COMPANIES} companies"));
    }
    if draft.constraints.len() > MAX_CONSTRAINTS {
        return Err(format!("A project scope holds at most {MAX_CONSTRAINTS} constraints"));
    }
    let targets = locators(&draft.targets, false)?;
    let exclude = locators(&draft.exclude, false)?;
    let mut constraints = Vec::new();
    for item in &draft.constraints {
        let kind = match item.kind.as_str() {
            "allow" | "deny" | "limit" => item.kind.clone(),
            _ => return Err("A constraint kind must be allow, deny, or limit".into()),
        };
        constraints.push(Constraint { kind, text: bounded(&item.text, MAX_CONSTRAINT, "Constraint text")? });
    }
    let mut companies = Vec::new();
    let mut seen_names = Vec::new();
    for company in &draft.companies {
        let company_name = bounded(&company.name, MAX_NAME, "Company name")?;
        let key = company_name.to_ascii_lowercase();
        if seen_names.iter().any(|have: &String| have == &key) {
            return Err(format!("Company {company_name} is already in this scope"));
        }
        seen_names.push(key);
        if company.lines.len() > MAX_LINES {
            return Err(format!("Company {company_name} holds at most {MAX_LINES} scope lines"));
        }
        let mut hosts = Vec::new();
        let mut nets = Vec::new();
        let mut keywords = Vec::new();
        for line in &company.lines {
            match class_entry(line)? {
                Classed::Skip => {}
                Classed::Locator(Locator::Host(host)) => hosts.push(host),
                Classed::Locator(Locator::Net(net)) => nets.push(net),
                Classed::Keyword(word) => keywords.push(word),
            }
        }
        companies.push(Company {
            name: company_name,
            reason: optional_text(&company.reason, MAX_REASON, "Company reason")?,
            hosts,
            nets,
            keywords,
        });
    }
    if targets.is_empty() && exclude.is_empty() && notes.is_empty() && constraints.is_empty() && companies.is_empty() {
        return Err("A project scope needs a target, an exclusion, a note, a company, or a constraint".into());
    }
    Ok(Engagement { name, targets, exclude, notes, strict: draft.strict, noise, constraints, companies })
}

pub fn declared(scope: &Engagement) -> Vec<DeclaredAsset> {
    let mut assets = Vec::new();
    push_locators(&mut assets, &scope.targets);
    for company in &scope.companies {
        for host in &company.hosts {
            push_asset(&mut assets, host.display.clone(), Locator::Host(host.clone()).kind());
        }
        for net in &company.nets {
            push_asset(&mut assets, net.display.clone(), "host");
        }
    }
    assets
}

pub fn in_scope(scope: &Engagement, asset: &str) -> bool {
    let Ok(locator) = class_entry(asset) else { return false };
    let Classed::Locator(candidate) = locator else { return false };
    if matches_any(&scope.exclude, &candidate, false) {
        return false;
    }
    if matches_any(&scope.targets, &candidate, scope.strict) {
        return true;
    }
    for company in &scope.companies {
        if company.hosts.iter().any(|host| host_hit(host, &candidate, scope.strict)) {
            return true;
        }
        if company.nets.iter().any(|net| net_hit(net, &candidate)) {
            return true;
        }
    }
    false
}

pub fn require_in_scope(scope: &Engagement, asset: &str) -> Result<(), String> {
    let asset = asset.trim();
    if asset.is_empty() {
        return Err("Name the asset to check".into());
    }
    if scope.targets.is_empty() && scope.companies.iter().all(|company| company.hosts.is_empty() && company.nets.is_empty()) {
        return Err("No project target is declared".into());
    }
    if in_scope(scope, asset) {
        Ok(())
    } else {
        Err(format!("{asset} is outside the declared project scope"))
    }
}

pub fn query(scope: &Engagement, owned: &[String]) -> ScopeView {
    let mut asset_labels = Vec::new();
    for label in owned.iter().take(MAX_OWNED) {
        if in_scope(scope, label) && !asset_labels.iter().any(|have: &String| same(have, label)) {
            asset_labels.push(label.clone());
        }
    }
    ScopeView {
        name: scope.name.clone(),
        targets: scope.targets.iter().map(|item| item.display().to_string()).collect(),
        exclude: scope.exclude.iter().map(|item| item.display().to_string()).collect(),
        notes: scope.notes.clone(),
        strict: scope.strict,
        noise: scope.noise.clone(),
        constraints: scope.constraints.clone(),
        companies: scope.companies.clone(),
        asset_labels,
    }
}

pub fn filter_companies<'a>(scope: &'a Engagement, search: &str) -> Vec<&'a Company> {
    let needle = search.trim().to_ascii_lowercase();
    scope
        .companies
        .iter()
        .filter(|company| needle.is_empty() || company.name.to_ascii_lowercase().contains(&needle))
        .collect()
}

fn push_locators(assets: &mut Vec<DeclaredAsset>, locators: &[Locator]) {
    for locator in locators {
        push_asset(assets, locator.display().to_string(), locator.kind());
    }
}

fn push_asset(assets: &mut Vec<DeclaredAsset>, label: String, kind: &str) {
    if assets.iter().any(|have| same(&have.label, &label)) {
        return;
    }
    assets.push(DeclaredAsset { label, kind: kind.to_string() });
}

fn locators(entries: &[String], allow_keyword: bool) -> Result<Vec<Locator>, String> {
    let mut out = Vec::new();
    for entry in entries {
        match class_entry(entry)? {
            Classed::Skip => {}
            Classed::Locator(locator) => {
                if !out.iter().any(|have: &Locator| same(have.display(), locator.display())) {
                    out.push(locator);
                }
            }
            Classed::Keyword(_) if allow_keyword => {}
            Classed::Keyword(word) => return Err(format!("{word} is not a host, domain, address, or network")),
        }
    }
    Ok(out)
}

fn class_entry(raw: &str) -> Result<Classed, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENTRY || trimmed.chars().any(char::is_control) {
        return Err("A scope entry must be 1–256 characters without control characters".into());
    }
    if placeholder(trimmed) {
        return Ok(Classed::Skip);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("keyword:") {
        let word = rest.trim();
        if word.is_empty() || word.len() > MAX_NAME || word.chars().any(char::is_control) {
            return Err("A keyword entry must be 1–200 characters".into());
        }
        return Ok(Classed::Keyword(word.to_string()));
    }
    if lower.contains("://") {
        return Ok(Classed::Locator(Locator::Host(parse_url(&lower)?)));
    }
    if let Some((addr, _prefix)) = lower.split_once('/') {
        if parse_ip(addr).is_some() || addr.starts_with('[') {
            return Ok(Classed::Locator(Locator::Net(parse_cidr(&lower)?)));
        }
        return Err(format!("{trimmed} is not a host, domain, address, or network"));
    }
    if let Some(ip) = parse_ip(&lower) {
        return Ok(Classed::Locator(Locator::Host(address_pat(ip))));
    }
    if looks_like_domain(&lower) {
        let host = lower.strip_prefix("*.").unwrap_or(&lower).trim_end_matches('.').to_string();
        return Ok(Classed::Locator(Locator::Host(HostPat { display: host.clone(), host, path: String::new(), address: false })));
    }
    if looks_like_label(&lower) {
        return Ok(Classed::Locator(Locator::Host(HostPat {
            display: lower.clone(),
            host: lower,
            path: String::new(),
            address: false,
        })));
    }
    Err(format!("{trimmed} is not a host, domain, address, or network"))
}

fn address_pat(ip: Ip) -> HostPat {
    let host = match ip {
        Ip::V4(bits) => Ipv4Addr::from(bits).to_string(),
        Ip::V6(bits) => Ipv6Addr::from(bits).to_string(),
    };
    HostPat { display: host.clone(), host, path: String::new(), address: true }
}

fn parse_url(raw: &str) -> Result<HostPat, String> {
    let rest = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    if rest.is_empty() {
        return Err("A URL target needs a host".into());
    }
    let (hostport, path_raw) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    let host = if let Some(body) = hostport.strip_prefix('[') {
        let end = body.find(']').ok_or_else(|| "An IPv6 URL host is missing its closing bracket".to_string())?;
        body[..end].to_string()
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("{raw} is not a host, domain, address, or network"));
        }
        host.to_string()
    } else {
        hostport.to_string()
    };
    if host.is_empty() || !looks_like_domain(&host) && !looks_like_label(&host) && parse_ip(&host).is_none() {
        return Err(format!("{raw} is not a host, domain, address, or network"));
    }
    let path = path_raw.trim_end_matches('/');
    let path = if path.is_empty() || path == "/" { String::new() } else { path.to_string() };
    let address = parse_ip(&host).is_some();
    let display = if path.is_empty() { host.clone() } else { format!("{host}{path}") };
    Ok(HostPat { display, host, path, address })
}

fn parse_cidr(raw: &str) -> Result<Cidr, String> {
    let (addr, prefix_raw) = raw.split_once('/').ok_or_else(|| format!("{raw} is not a network prefix"))?;
    let addr = addr.trim_start_matches('[').trim_end_matches(']');
    let prefix: u8 = prefix_raw.parse().map_err(|_| format!("{raw} is not a network prefix"))?;
    match parse_ip(addr) {
        Some(Ip::V4(bits)) => {
            if !(16..=32).contains(&prefix) {
                return Err(format!("{raw} is outside the /16-/32 prefix range"));
            }
            let display = format!("{}/{prefix}", Ipv4Addr::from(bits));
            Ok(Cidr { display, family: Family::V4 { network: bits, prefix } })
        }
        Some(Ip::V6(bits)) => {
            if !(32..=128).contains(&prefix) {
                return Err(format!("{raw} is outside the /32-/128 prefix range"));
            }
            let display = format!("{}/{prefix}", Ipv6Addr::from(bits));
            Ok(Cidr { display, family: Family::V6 { network: bits, prefix } })
        }
        None => Err(format!("{raw} is not a network prefix")),
    }
}

fn matches_any(locators: &[Locator], candidate: &Locator, strict: bool) -> bool {
    locators.iter().any(|locator| match (locator, candidate) {
        (Locator::Net(net), other) => net_hit(net, other),
        (Locator::Host(host), other) => host_hit(host, other, strict),
    })
}

fn host_hit(pat: &HostPat, candidate: &Locator, strict: bool) -> bool {
    let Locator::Host(asset) = candidate else { return false };
    if !host_eq(pat, &asset.host, strict) {
        return false;
    }
    if pat.path.is_empty() {
        return true;
    }
    asset.path == pat.path || asset.path.starts_with(&format!("{}/", pat.path.trim_end_matches('/')))
}

fn host_eq(pat: &HostPat, host: &str, strict: bool) -> bool {
    if host.eq_ignore_ascii_case(&pat.host) {
        return true;
    }
    if pat.address || strict || !pat.host.contains('.') {
        return false;
    }
    host.to_ascii_lowercase().ends_with(&format!(".{}", pat.host.to_ascii_lowercase()))
}

fn net_hit(net: &Cidr, candidate: &Locator) -> bool {
    let Locator::Host(asset) = candidate else { return false };
    let Some(ip) = parse_ip(&asset.host) else { return false };
    match (&net.family, ip) {
        (Family::V4 { network, prefix }, Ip::V4(addr)) => {
            let mask = if *prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(*prefix)) };
            addr & mask == *network & mask
        }
        (Family::V6 { network, prefix }, Ip::V6(addr)) => {
            let mask = if *prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(*prefix)) };
            addr & mask == *network & mask
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum Ip {
    V4(u32),
    V6(u128),
}

fn parse_ip(raw: &str) -> Option<Ip> {
    if let Ok(addr) = raw.parse::<Ipv4Addr>() {
        return Some(Ip::V4(u32::from(addr)));
    }
    if let Ok(addr) = raw.parse::<Ipv6Addr>() {
        return Some(Ip::V6(u128::from(addr)));
    }
    None
}

fn looks_like_domain(value: &str) -> bool {
    let value = value.strip_prefix("*.").unwrap_or(value).trim_end_matches('.');
    if value.len() > 253 || !value.contains('.') {
        return false;
    }
    value.split('.').all(looks_like_label)
}

fn looks_like_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

fn placeholder(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "none" | "n/a" | "na" | "null" | "nil" | "-" | "无")
}

fn bounded(value: &str, max: usize, label: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(format!("{label} must be 1–{max} characters without control characters"));
    }
    Ok(value.to_string())
}

fn optional_text(value: &str, max: usize, label: &str) -> Result<String, String> {
    let value = value.trim();
    if value.chars().any(char::is_control) || value.len() > max {
        return Err(format!("{label} must be at most {max} characters without control characters"));
    }
    Ok(value.to_string())
}

fn noise_of(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Ok(String::new());
    }
    if matches!(value.as_str(), "quiet" | "normal" | "loud") {
        Ok(value)
    } else {
        Err("Noise must be quiet, normal, loud, or empty".into())
    }
}

fn same(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Engagement {
        engage(ScopeDraft {
            name: "North desk".into(),
            targets: vec!["app.example".into(), "none".into(), "10.1.0.0/16".into(), "https://app.example/admin".into()],
            exclude: vec!["skip.example".into()],
            notes: "Owner named the desk.".into(),
            strict: false,
            noise: "quiet".into(),
            constraints: vec![Constraint { kind: "limit".into(), text: "No load generation.".into() }],
            companies: vec![CompanyDraft {
                name: "Northwind".into(),
                reason: "Certificate name".into(),
                lines: vec!["north.example".into(), "keyword:acme".into()],
            }],
        })
        .unwrap()
    }

    #[test]
    fn set_and_query_project_scope() {
        let scope = sample();
        let view = query(&scope, &["app.example".into(), "other.test".into(), "10.1.2.3".into(), "a.north.example".into()]);
        assert_eq!(view.name, "North desk");
        assert!(view.targets.iter().any(|item| item == "app.example"));
        assert!(view.targets.iter().any(|item| item == "10.1.0.0/16"));
        assert!(!view.targets.iter().any(|item| item == "none"));
        assert_eq!(view.notes, "Owner named the desk.");
        assert_eq!(view.noise, "quiet");
        assert_eq!(view.constraints[0].text, "No load generation.");
        assert_eq!(view.companies[0].name, "Northwind");
        assert_eq!(view.companies[0].keywords, vec!["acme".to_string()]);
        assert!(view.asset_labels.iter().any(|item| item == "app.example"));
        assert!(view.asset_labels.iter().any(|item| item == "10.1.2.3"));
        assert!(view.asset_labels.iter().any(|item| item == "a.north.example"));
        assert!(!view.asset_labels.iter().any(|item| item == "other.test"));
        let listed = filter_companies(&scope, "wind");
        assert_eq!(listed.len(), 1);
    }

    #[test]
    fn an_out_of_scope_asset_is_flagged_by_a_reader() {
        let scope = sample();
        require_in_scope(&scope, "app.example").unwrap();
        require_in_scope(&scope, "a.north.example").unwrap();
        require_in_scope(&scope, "10.1.9.9").unwrap();
        let outside = require_in_scope(&scope, "other.test").unwrap_err();
        assert!(outside.contains("outside the declared project scope"));
        assert!(!outside.to_ascii_lowercase().contains("prompt"));
        let excluded = require_in_scope(&scope, "skip.example").unwrap_err();
        assert!(excluded.contains("outside the declared project scope"));
        let wide = engage(ScopeDraft {
            name: "Wide".into(),
            targets: vec!["0.0.0.0/0".into()],
            exclude: vec![],
            notes: String::new(),
            strict: false,
            noise: String::new(),
            constraints: vec![],
            companies: vec![],
        })
        .unwrap_err();
        assert!(wide.contains("/16-/32"));
        let mut strict = sample();
        strict.strict = true;
        require_in_scope(&strict, "app.example").unwrap();
        assert!(require_in_scope(&strict, "www.app.example").unwrap_err().contains("outside the declared project scope"));
        require_in_scope(&scope, "https://app.example/admin/users").unwrap();
        let path_only = engage(ScopeDraft {
            name: "Path desk".into(),
            targets: vec!["https://app.example/admin".into()],
            exclude: vec![],
            notes: String::new(),
            strict: true,
            noise: String::new(),
            constraints: vec![],
            companies: vec![],
        })
        .unwrap();
        require_in_scope(&path_only, "https://app.example/admin/users").unwrap();
        assert!(require_in_scope(&path_only, "https://app.example/public").unwrap_err().contains("outside the declared project scope"));
        assert!(require_in_scope(&scope, "www.skip.example").unwrap_err().contains("outside the declared project scope"));
    }

    #[test]
    fn yolo_stands_down_with_zero_prompts() {
        for action in ["set", "get", "check", "list_companies"] {
            assert!(stands_down("yolo", action), "{action}");
            assert!(!prompts("yolo", action), "{action}");
        }
        assert!(stands_down("limited", "get"));
        assert!(!stands_down("limited", "set"));
        assert!(!stands_down("review", "get"));
        assert!(prompts("review", "get"));
    }
}
