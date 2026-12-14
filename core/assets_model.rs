//! Owned-device inventory: scope, identity and merge.
//!
//! The model performs no I/O. It does not read JSON. The caller passes typed
//! drafts and receives a new inventory. Default scope is private IPv4, IPv4
//! link-local, IPv6 unique-local and IPv6 link-local. Any other target needs
//! an explicit scope entry.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_ASSETS: usize = 1024;
pub const MAX_BATCH: usize = 256;
pub const MAX_SCOPE: usize = 64;
pub const MAX_SERVICES: usize = 32;
pub const MAX_NAME: usize = 128;
pub const MAX_LABEL: usize = 64;

pub const DEFAULT_SCOPE: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub port: u16,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub host: String,
    pub ip: String,
    pub mac: String,
    pub name: String,
    pub kind: String,
    pub services: Vec<Service>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub tested: bool,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetDraft {
    pub host: String,
    pub ip: String,
    pub mac: String,
    pub name: String,
    pub kind: String,
    pub services: Vec<Service>,
    pub seen_at: u64,
    pub tested: bool,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceHit {
    pub address: String,
    pub port: u16,
    pub service: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery {
    pub target: String,
    pub services: Vec<ServiceHit>,
    pub ssdp: Vec<String>,
    pub seen_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeEntry {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
    Name(String),
}

impl ScopeEntry {
    pub fn canonical(&self) -> String {
        match self {
            Self::V4 { network, prefix } => format!("{}/{}", Ipv4Addr::from(*network), prefix),
            Self::V6 { network, prefix } => format!("{}/{}", Ipv6Addr::from(*network), prefix),
            Self::Name(name) => name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Inventory {
    pub assets: Vec<Asset>,
    pub scope: Vec<ScopeEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    pub inventory: Inventory,
    pub added: usize,
    pub merged: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Addr {
    V4(u32),
    V6(u128),
}

fn outside(target: &str) -> String {
    format!("{target} is outside the owned scope")
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

fn in_v4(addr: u32, network: u32, prefix: u8) -> bool {
    let mask = mask_v4(prefix);
    (addr & mask) == (network & mask)
}

fn in_v6(addr: u128, network: u128, prefix: u8) -> bool {
    let mask = mask_v6(prefix);
    (addr & mask) == (network & mask)
}

fn parse_addr(raw: &str) -> Option<Addr> {
    let trimmed = raw.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(value) = bare.parse::<Ipv4Addr>() {
        return Some(Addr::V4(u32::from(value)));
    }
    if let Ok(value) = bare.parse::<Ipv6Addr>() {
        let bits = u128::from(value);
        // IPv4-mapped addresses are the embedded IPv4 address for scope checks.
        if bits >> 32 == 0xffff {
            return Some(Addr::V4(bits as u32));
        }
        return Some(Addr::V6(bits));
    }
    None
}

fn display_addr(addr: Addr) -> String {
    match addr {
        Addr::V4(value) => Ipv4Addr::from(value).to_string(),
        Addr::V6(value) => Ipv6Addr::from(value).to_string(),
    }
}

fn default_private(addr: Addr) -> bool {
    match addr {
        Addr::V4(value) => {
            in_v4(value, u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8)
                || in_v4(value, u32::from(Ipv4Addr::new(172, 16, 0, 0)), 12)
                || in_v4(value, u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16)
                || in_v4(value, u32::from(Ipv4Addr::new(169, 254, 0, 0)), 16)
        }
        Addr::V6(value) => {
            let ula = u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
            let link = u128::from(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0));
            in_v6(value, ula, 7) || in_v6(value, link, 10)
        }
    }
}

fn entry_contains(entry: &ScopeEntry, addr: Addr) -> bool {
    match (entry, addr) {
        (ScopeEntry::V4 { network, prefix }, Addr::V4(value)) => in_v4(value, *network, *prefix),
        (ScopeEntry::V6 { network, prefix }, Addr::V6(value)) => in_v6(value, *network, *prefix),
        _ => false,
    }
}

pub fn normalize_hostname(raw: &str) -> Result<String, String> {
    let value = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 {
        return Err("Host name length is invalid".into());
    }
    if value.contains('/') || value.contains(':') || value.contains('%') || value.contains(' ') || value.contains('\0') {
        return Err("Host name contains a character a scope entry cannot use".into());
    }
    for label in value.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            return Err("Host name labels must be letters, digits, hyphens or underscores".into());
        }
    }
    Ok(value)
}

pub fn normalize_mac(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Ok(String::new());
    }
    let hex: String = raw.chars().filter(|ch| ch.is_ascii_hexdigit()).collect();
    if hex.len() != 12 || hex.len() + raw.chars().filter(|ch| matches!(ch, ':' | '-' | '.')).count() < raw.chars().filter(|ch| !ch.is_ascii_whitespace()).count() {
        return Err("MAC address must be 48 bits".into());
    }
    let hex = hex.to_ascii_lowercase();
    if hex == "000000000000" {
        return Ok(String::new());
    }
    if hex == "ffffffffffff" {
        return Err("Broadcast MAC is not a device".into());
    }
    let mut out = String::with_capacity(17);
    for (index, ch) in hex.chars().enumerate() {
        if index > 0 && index % 2 == 0 {
            out.push(':');
        }
        out.push(ch);
    }
    Ok(out)
}

fn clean_label(raw: &str, field: &str, max: usize, allow_empty: bool) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() && allow_empty {
        return Ok(String::new());
    }
    if value.is_empty() || value.len() > max || value.chars().any(|ch| ch.is_control()) {
        return Err(format!("{field} must be 1–{max} characters without control characters"));
    }
    Ok(value.to_string())
}

fn clean_source(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok("owner".into());
    }
    if value.len() > 32 || !value.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
        return Err("Asset source must be 1–32 letters, digits, hyphens or underscores".into());
    }
    Ok(value.to_string())
}

fn canonical_ip(raw: &str) -> Result<String, String> {
    let Some(addr) = parse_addr(raw.trim()) else {
        return Err(format!("{} is not an IP address", raw.trim()));
    };
    Ok(display_addr(addr))
}

fn normalize_draft(draft: &AssetDraft) -> Result<AssetDraft, String> {
    let mac = normalize_mac(&draft.mac)?;
    let ip = if draft.ip.trim().is_empty() {
        String::new()
    } else {
        canonical_ip(&draft.ip)?
    };
    let host = if draft.host.trim().is_empty() {
        String::new()
    } else if parse_addr(draft.host.trim()).is_some() {
        canonical_ip(&draft.host)?
    } else {
        normalize_hostname(&draft.host)?
    };
    if host.is_empty() && ip.is_empty() {
        return Err("An asset needs a host or an IP address".into());
    }
    let name = clean_label(&draft.name, "Asset name", MAX_NAME, true)?;
    let kind = clean_label(&draft.kind, "Asset kind", MAX_LABEL, true)?;
    let source = clean_source(&draft.source)?;
    if draft.services.len() > MAX_SERVICES {
        return Err(format!("An asset can keep at most {MAX_SERVICES} services"));
    }
    let mut services = Vec::new();
    for service in &draft.services {
        let label = if service.name.trim().is_empty() {
            "open".to_string()
        } else {
            clean_label(&service.name, "Service name", MAX_LABEL, false)?
        };
        if services.iter().any(|have: &Service| have.port == service.port && have.name == label) {
            continue;
        }
        services.push(Service { port: service.port, name: label });
    }
    Ok(AssetDraft {
        host,
        ip,
        mac,
        name,
        kind,
        services,
        seen_at: draft.seen_at,
        tested: draft.tested,
        source,
    })
}

fn draft_targets(draft: &AssetDraft) -> Result<Vec<String>, String> {
    let mut targets = Vec::new();
    if !draft.ip.is_empty() {
        targets.push(draft.ip.clone());
    }
    if !draft.host.is_empty() && (draft.ip.is_empty() || parse_addr(&draft.host).is_some()) && !targets.contains(&draft.host) {
        targets.push(draft.host.clone());
    }
    if targets.is_empty() {
        return Err("An asset needs a host or an IP address".into());
    }
    Ok(targets)
}

pub fn target_in_scope(scope: &[ScopeEntry], target: &str) -> Result<bool, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("A target is required".into());
    }
    if let Some(addr) = parse_addr(target) {
        if default_private(addr) {
            return Ok(true);
        }
        return Ok(scope.iter().any(|entry| entry_contains(entry, addr)));
    }
    let name = normalize_hostname(target)?;
    Ok(scope.iter().any(|entry| matches!(entry, ScopeEntry::Name(have) if have == &name)))
}

pub fn parse_scope(raw: &str) -> Result<ScopeEntry, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 253 || raw.contains('\0') {
        return Err("Scope entry must be a host or a CIDR prefix".into());
    }
    if let Some((addr, prefix_text)) = raw.split_once('/') {
        if prefix_text.is_empty() || !prefix_text.chars().all(|ch| ch.is_ascii_digit()) {
            return Err("Invalid prefix length".into());
        }
        let prefix: u16 = prefix_text.parse().map_err(|_| "Invalid prefix length".to_string())?;
        if let Ok(value) = addr.parse::<Ipv4Addr>() {
            if prefix > 32 {
                return Err("IPv4 prefix exceeds 32".into());
            }
            let prefix = prefix as u8;
            let network = u32::from(value) & mask_v4(prefix);
            return Ok(ScopeEntry::V4 { network, prefix });
        }
        if let Ok(value) = addr.parse::<Ipv6Addr>() {
            if prefix > 128 {
                return Err("IPv6 prefix exceeds 128".into());
            }
            let prefix = prefix as u8;
            let network = u128::from(value) & mask_v6(prefix);
            return Ok(ScopeEntry::V6 { network, prefix });
        }
        return Err("CIDR address is not an IP address".into());
    }
    if let Some(addr) = parse_addr(raw) {
        return match addr {
            Addr::V4(value) => Ok(ScopeEntry::V4 { network: value, prefix: 32 }),
            Addr::V6(value) => Ok(ScopeEntry::V6 { network: value, prefix: 128 }),
        };
    }
    Ok(ScopeEntry::Name(normalize_hostname(raw)?))
}

#[cfg(test)]
pub fn prefix_contains(cidr: &str, address: &str) -> Result<bool, String> {
    let entry = parse_scope(cidr)?;
    let address = address.trim();
    if let ScopeEntry::Name(name) = &entry {
        return Ok(normalize_hostname(address).ok().as_ref() == Some(name));
    }
    let Some(addr) = parse_addr(address) else {
        return Ok(false);
    };
    Ok(entry_contains(&entry, addr))
}

fn canonical_target(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Host is required".into());
    }
    if raw.len() > 253 {
        return Err("Host is too long".into());
    }
    if let Some(addr) = parse_addr(raw) {
        return Ok(display_addr(addr));
    }
    normalize_hostname(raw)
}

fn asset_matches(key: &str, asset: &Asset) -> bool {
    asset.host == key || (!asset.ip.is_empty() && asset.ip == key)
}

fn find_merge(assets: &[Asset], draft: &AssetDraft) -> Option<usize> {
    if !draft.mac.is_empty() {
        if let Some(index) = assets.iter().position(|asset| asset.mac == draft.mac) {
            return Some(index);
        }
    }
    if !draft.host.is_empty() {
        if let Some(index) = assets.iter().position(|asset| {
            asset.host == draft.host && (asset.mac.is_empty() || draft.mac.is_empty() || asset.mac == draft.mac)
        }) {
            return Some(index);
        }
    }
    if !draft.ip.is_empty() {
        if let Some(index) = assets.iter().position(|asset| {
            asset.ip == draft.ip && (asset.mac.is_empty() || draft.mac.is_empty() || asset.mac == draft.mac)
        }) {
            return Some(index);
        }
    }
    None
}

fn assign_if(slot: &mut String, incoming: &str, replace: bool) {
    if incoming.is_empty() {
        return;
    }
    if replace || slot.is_empty() {
        *slot = incoming.to_string();
    }
}

fn union_services(asset: &mut Asset, extra: &[Service]) -> Result<(), String> {
    for service in extra {
        if asset.services.iter().any(|have| have.port == service.port && have.name == service.name) {
            continue;
        }
        if asset.services.len() >= MAX_SERVICES {
            return Err(format!("An asset can keep at most {MAX_SERVICES} services"));
        }
        asset.services.push(service.clone());
    }
    asset.services.sort_by(|left, right| left.port.cmp(&right.port).then(left.name.cmp(&right.name)));
    Ok(())
}

fn merge_asset(asset: &mut Asset, draft: &AssetDraft) -> Result<(), String> {
    let newer = draft.seen_at >= asset.last_seen;
    if draft.seen_at > asset.last_seen {
        asset.last_seen = draft.seen_at;
    }
    if draft.seen_at < asset.first_seen {
        asset.first_seen = draft.seen_at;
    }
    assign_if(&mut asset.host, &draft.host, newer);
    assign_if(&mut asset.ip, &draft.ip, newer);
    assign_if(&mut asset.mac, &draft.mac, newer);
    assign_if(&mut asset.name, &draft.name, newer);
    assign_if(&mut asset.kind, &draft.kind, newer);
    assign_if(&mut asset.source, &draft.source, newer);
    if draft.tested {
        asset.tested = true;
    }
    union_services(asset, &draft.services)
}

fn asset_from_draft(draft: &AssetDraft) -> Asset {
    let mut services = draft.services.clone();
    services.sort_by(|left, right| left.port.cmp(&right.port).then(left.name.cmp(&right.name)));
    Asset {
        host: draft.host.clone(),
        ip: draft.ip.clone(),
        mac: draft.mac.clone(),
        name: draft.name.clone(),
        kind: draft.kind.clone(),
        services,
        first_seen: draft.seen_at,
        last_seen: draft.seen_at,
        tested: draft.tested,
        source: draft.source.clone(),
    }
}

pub fn insert(inventory: &Inventory, drafts: &[AssetDraft]) -> Result<InsertOutcome, String> {
    if drafts.is_empty() {
        return Err("Insert needs at least one asset".into());
    }
    if drafts.len() > MAX_BATCH {
        return Err(format!("Insert accepts at most {MAX_BATCH} assets at once"));
    }
    let mut normalized = Vec::with_capacity(drafts.len());
    for draft in drafts {
        let draft = normalize_draft(draft)?;
        for target in draft_targets(&draft)? {
            if !target_in_scope(&inventory.scope, &target)? {
                return Err(outside(&target));
            }
        }
        normalized.push(draft);
    }
    let mut next = inventory.clone();
    let mut added = 0usize;
    let mut merged = 0usize;
    for draft in normalized {
        if let Some(index) = find_merge(&next.assets, &draft) {
            merge_asset(&mut next.assets[index], &draft)?;
            merged += 1;
        } else {
            if next.assets.len() >= MAX_ASSETS {
                return Err(format!("The inventory holds at most {MAX_ASSETS} assets"));
            }
            next.assets.push(asset_from_draft(&draft));
            added += 1;
        }
    }
    Ok(InsertOutcome { inventory: next, added, merged })
}

pub fn list_assets(inventory: &Inventory) -> Vec<Asset> {
    let mut rows = inventory.assets.clone();
    rows.sort_by(|left, right| left.ip.cmp(&right.ip).then(left.host.cmp(&right.host)).then(left.mac.cmp(&right.mac)));
    rows
}

pub fn list_untested(inventory: &Inventory) -> Vec<Asset> {
    list_assets(inventory).into_iter().filter(|asset| !asset.tested).collect()
}

pub fn add_scope(inventory: &Inventory, entries: &[String]) -> Result<Inventory, String> {
    if entries.is_empty() {
        return Err("Scope needs a host or a CIDR prefix".into());
    }
    if entries.len() > MAX_SCOPE {
        return Err(format!("The owned scope holds at most {MAX_SCOPE} entries"));
    }
    let mut parsed = Vec::with_capacity(entries.len());
    for entry in entries {
        parsed.push(parse_scope(entry)?);
    }
    let mut next = inventory.clone();
    for entry in parsed {
        if next.scope.contains(&entry) {
            continue;
        }
        if next.scope.len() >= MAX_SCOPE {
            return Err(format!("The owned scope holds at most {MAX_SCOPE} entries"));
        }
        next.scope.push(entry);
    }
    Ok(next)
}

pub fn delete_by_host(inventory: &Inventory, host: &str) -> Result<(Inventory, usize), String> {
    let key = canonical_target(host)?;
    let mut next = inventory.clone();
    let before = next.assets.len();
    next.assets.retain(|asset| !asset_matches(&key, asset));
    let removed = before - next.assets.len();
    Ok((next, removed))
}

fn asset_in_scope(scope: &[ScopeEntry], asset: &Asset) -> bool {
    if !asset.ip.is_empty() && target_in_scope(scope, &asset.ip).unwrap_or(false) {
        return true;
    }
    !asset.host.is_empty() && target_in_scope(scope, &asset.host).unwrap_or(false)
}

pub fn test_target(inventory: &Inventory, target: &str, seen_at: u64) -> Result<(Inventory, usize), String> {
    let key = canonical_target(target)?;
    let direct = target_in_scope(&inventory.scope, &key)?;
    if !direct && !inventory.assets.iter().any(|asset| asset_matches(&key, asset) && asset_in_scope(&inventory.scope, asset)) {
        return Err(outside(&key));
    }
    let mut next = inventory.clone();
    let mut matched = 0usize;
    for asset in &mut next.assets {
        if asset_matches(&key, asset) {
            asset.tested = true;
            if seen_at > asset.last_seen {
                asset.last_seen = seen_at;
            }
            matched += 1;
        }
    }
    Ok((next, matched))
}

fn split_endpoint(raw: &str) -> Result<(String, Option<u16>), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Discovery address is empty".into());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err("Discovery address is missing the closing bracket".into());
        };
        let port = if let Some(text) = tail.strip_prefix(':') {
            if text.is_empty() {
                None
            } else {
                Some(parse_port(text)?)
            }
        } else if tail.is_empty() {
            None
        } else {
            return Err("Discovery address has trailing characters".into());
        };
        return Ok((canonical_ip(host)?, port));
    }
    if parse_addr(raw).is_some() {
        return Ok((canonical_ip(raw)?, None));
    }
    if let Some((host, port_text)) = raw.rsplit_once(':') {
        if parse_addr(host).is_some() && !host.contains(':') {
            return Ok((canonical_ip(host)?, Some(parse_port(port_text)?)));
        }
    }
    Err(format!("{raw} is not a discovery address"))
}

fn parse_port(text: &str) -> Result<u16, String> {
    let value: u32 = text.parse().map_err(|_| format!("{text} is not a port"))?;
    if value > u32::from(u16::MAX) {
        return Err(format!("{text} is not a port"));
    }
    Ok(value as u16)
}

fn push_service(row: &mut AssetDraft, port: u16, name: &str) -> Result<(), String> {
    let label = if name.trim().is_empty() {
        "open".to_string()
    } else {
        clean_label(name, "Service name", MAX_LABEL, false)?
    };
    if row.services.iter().any(|have| have.port == port && have.name == label) {
        return Ok(());
    }
    if row.services.len() >= MAX_SERVICES {
        return Err(format!("An asset can keep at most {MAX_SERVICES} services"));
    }
    row.services.push(Service { port, name: label });
    Ok(())
}

pub fn drafts_from_discovery(document: &Discovery) -> Result<Vec<AssetDraft>, String> {
    let mut rows: Vec<AssetDraft> = Vec::new();
    for hit in &document.services {
        if hit.address.trim().is_empty() {
            continue;
        }
        let (ip, addr_port) = split_endpoint(&hit.address)?;
        let port = if hit.port != 0 { hit.port } else { addr_port.unwrap_or(0) };
        let index = if let Some(found) = rows.iter().position(|row| row.ip == ip) {
            found
        } else {
            rows.push(AssetDraft {
                host: ip.clone(),
                ip: ip.clone(),
                mac: String::new(),
                name: String::new(),
                kind: "device".into(),
                services: Vec::new(),
                seen_at: document.seen_at,
                tested: false,
                source: "discovery".into(),
            });
            rows.len() - 1
        };
        rows[index].tested = true;
        push_service(&mut rows[index], port, &hit.service)?;
    }
    for peer in &document.ssdp {
        if peer.trim().is_empty() {
            continue;
        }
        let (ip, addr_port) = split_endpoint(peer)?;
        let port = addr_port.unwrap_or(1900);
        let index = if let Some(found) = rows.iter().position(|row| row.ip == ip) {
            found
        } else {
            rows.push(AssetDraft {
                host: ip.clone(),
                ip: ip.clone(),
                mac: String::new(),
                name: String::new(),
                kind: "device".into(),
                services: Vec::new(),
                seen_at: document.seen_at,
                tested: false,
                source: "discovery".into(),
            });
            rows.len() - 1
        };
        push_service(&mut rows[index], port, "ssdp")?;
    }
    if rows.len() == 1 && !document.target.contains('/') && parse_addr(document.target.trim()).is_none() {
        if let Ok(name) = normalize_hostname(&document.target) {
            rows[0].host = name;
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(host: &str, ip: &str, mac: &str, seen_at: u64, tested: bool) -> AssetDraft {
        AssetDraft {
            host: host.into(),
            ip: ip.into(),
            mac: mac.into(),
            name: String::new(),
            kind: "device".into(),
            services: vec![Service { port: 22, name: "ssh".into() }],
            seen_at,
            tested,
            source: "owner".into(),
        }
    }

    #[test]
    fn scope_refusal_of_public_and_out_of_scope_host() {
        let inventory = Inventory::default();
        let refused = ["8.8.8.8", "203.0.113.5", "100.64.1.1", "127.0.0.1", "::ffff:8.8.8.8"];
        for target in refused {
            let err = insert(&inventory, &[draft("", target, "", 1, false)]).unwrap_err();
            assert!(err.contains("outside the owned scope"), "{target}: {err}");
            let err = test_target(&inventory, target, 2).unwrap_err();
            assert!(err.contains("outside the owned scope"), "{target}: {err}");
        }
        let named_err = insert(&inventory, &[draft("printer.local", "", "", 1, false)]).unwrap_err();
        assert!(named_err.contains("outside the owned scope"), "{named_err}");
        let named_test = test_target(&inventory, "printer.local", 2).unwrap_err();
        assert!(named_test.contains("outside the owned scope"), "{named_test}");
        assert!(inventory.assets.is_empty());
        let allowed = insert(&inventory, &[draft("router", "192.168.1.9", "", 1, false)]).unwrap();
        assert_eq!(allowed.added, 1);
        assert!(target_in_scope(&inventory.scope, "10.1.2.3").unwrap());
        assert!(target_in_scope(&inventory.scope, "172.16.0.1").unwrap());
        assert!(target_in_scope(&inventory.scope, "172.31.255.255").unwrap());
        assert!(!target_in_scope(&inventory.scope, "172.32.0.1").unwrap());
        assert!(target_in_scope(&inventory.scope, "169.254.1.10").unwrap());
        assert!(target_in_scope(&inventory.scope, "fd12:3456:789a::1").unwrap());
        assert!(target_in_scope(&inventory.scope, "fe80::1").unwrap());
        assert!(!target_in_scope(&inventory.scope, "fec0::1").unwrap());
        assert!(target_in_scope(&inventory.scope, "::ffff:192.168.0.9").unwrap());

        let widened = add_scope(&inventory, &["8.8.8.8/32".into(), "Printer.Local".into()]).unwrap();
        let public_one = insert(&widened, &[draft("", "8.8.8.8", "", 3, false)]).unwrap();
        assert_eq!(public_one.added, 1);
        let neighbor = insert(&widened, &[draft("", "8.8.8.9", "", 3, false)]).unwrap_err();
        assert!(neighbor.contains("outside the owned scope"));
        let named = insert(&widened, &[draft("printer.local", "", "", 4, false)]).unwrap();
        assert_eq!(named.added, 1);
        let everything = add_scope(&inventory, &["0.0.0.0/0".into()]).unwrap();
        assert!(target_in_scope(&everything.scope, "1.1.1.1").unwrap());
        let mixed = insert(
            &inventory,
            &[draft("", "192.168.1.2", "", 1, false), draft("", "198.51.100.10", "", 1, false)],
        )
        .unwrap_err();
        assert!(mixed.contains("198.51.100.10"));
        assert!(mixed.contains("outside the owned scope"));
    }

    #[test]
    fn dedupe_by_mac_or_host_merges_last_seen() {
        let inventory = Inventory::default();
        let first = insert(&inventory, &[draft("router", "192.168.1.10", "AA-BB-CC-DD-EE-FF", 1_000, false)]).unwrap();
        assert_eq!(first.added, 1);
        let mut later = draft("router", "192.168.1.20", "aabbccddeeff", 2_000, false);
        later.services = vec![Service { port: 80, name: "http".into() }];
        let merged = insert(&first.inventory, &[later]).unwrap();
        assert_eq!(merged.merged, 1);
        assert_eq!(merged.added, 0);
        assert_eq!(merged.inventory.assets.len(), 1);
        let asset = &merged.inventory.assets[0];
        assert_eq!(asset.mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(asset.ip, "192.168.1.20");
        assert_eq!(asset.first_seen, 1_000);
        assert_eq!(asset.last_seen, 2_000);
        assert_eq!(asset.services.len(), 2);

        let mut older = draft("router", "192.168.1.5", "aa:bb:cc:dd:ee:ff", 500, false);
        older.services.clear();
        let replay = insert(&merged.inventory, &[older]).unwrap();
        let asset = &replay.inventory.assets[0];
        assert_eq!(asset.first_seen, 500);
        assert_eq!(asset.last_seen, 2_000);
        assert_eq!(asset.ip, "192.168.1.20");

        let host_first = insert(&inventory, &[draft("printer", "192.168.1.30", "", 1_000, false)]).unwrap();
        let host_later = insert(&host_first.inventory, &[draft("Printer", "192.168.1.31", "", 2_500, false)]).unwrap();
        assert_eq!(host_later.merged, 1);
        assert_eq!(host_later.inventory.assets.len(), 1);
        assert_eq!(host_later.inventory.assets[0].ip, "192.168.1.31");
        assert_eq!(host_later.inventory.assets[0].first_seen, 1_000);
        assert_eq!(host_later.inventory.assets[0].last_seen, 2_500);

        let left = insert(&inventory, &[draft("shared", "192.168.1.40", "aa:bb:cc:dd:ee:01", 10, false)]).unwrap();
        let both = insert(&left.inventory, &[draft("shared", "192.168.1.41", "aa:bb:cc:dd:ee:02", 11, false)]).unwrap();
        assert_eq!(both.added, 1);
        assert_eq!(both.inventory.assets.len(), 2);
    }

    #[test]
    fn untested_listing_returns_only_untested_assets() {
        let inventory = Inventory::default();
        let stored = insert(
            &inventory,
            &[draft("alpha", "192.168.1.8", "", 10, false), draft("beta", "192.168.1.9", "", 10, true)],
        )
        .unwrap();
        let pending = list_untested(&stored.inventory);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].host, "alpha");
        let marked = test_target(&stored.inventory, "alpha", 40).unwrap();
        assert_eq!(marked.1, 1);
        assert!(list_untested(&marked.0).is_empty());
        assert_eq!(list_assets(&marked.0).iter().find(|asset| asset.host == "alpha").unwrap().last_seen, 40);

        let discovery = drafts_from_discovery(&Discovery {
            target: "nas.home".into(),
            services: vec![ServiceHit { address: "192.168.1.20:22".into(), port: 22, service: "ssh".into() }],
            ssdp: vec!["192.168.1.21:1900".into(), "192.168.1.20:1900".into()],
            seen_at: 5_000,
        })
        .unwrap();
        assert_eq!(discovery.len(), 2);
        assert_eq!(discovery[0].ip, "192.168.1.20");
        assert!(discovery[0].tested);
        assert!(!discovery[1].tested);
        let named = drafts_from_discovery(&Discovery {
            target: "nas.home".into(),
            services: vec![ServiceHit { address: "192.168.1.20:22".into(), port: 22, service: "ssh".into() }],
            ssdp: vec![],
            seen_at: 5_000,
        })
        .unwrap();
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].host, "nas.home");
        assert_eq!(named[0].ip, "192.168.1.20");
        let from_scan = insert(&Inventory::default(), &discovery).unwrap();
        let unseen = list_untested(&from_scan.inventory);
        assert_eq!(unseen.len(), 1);
        assert_eq!(unseen[0].ip, "192.168.1.21");
        assert!(unseen[0].services.iter().any(|service| service.name == "ssdp"));
    }

    #[test]
    fn delete_by_host_removes_matching_assets() {
        let inventory = Inventory::default();
        let stored = insert(
            &inventory,
            &[
                draft("alpha", "192.168.1.2", "aa:bb:cc:dd:ee:11", 1, false),
                draft("beta", "192.168.1.3", "aa:bb:cc:dd:ee:12", 1, false),
                draft("Alpha", "192.168.1.4", "aa:bb:cc:dd:ee:13", 1, true),
            ],
        )
        .unwrap();
        assert_eq!(stored.inventory.assets.len(), 3);
        let (left, removed) = delete_by_host(&stored.inventory, "ALPHA").unwrap();
        assert_eq!(removed, 2);
        assert_eq!(left.assets.len(), 1);
        assert_eq!(left.assets[0].host, "beta");
        let (still, removed_again) = delete_by_host(&left, "alpha").unwrap();
        assert_eq!(removed_again, 0);
        assert_eq!(still.assets.len(), 1);
        let (gone, removed_ip) = delete_by_host(&still, "192.168.1.3").unwrap();
        assert_eq!(removed_ip, 1);
        assert!(gone.assets.is_empty());
    }

    #[test]
    fn cidr_matching_covers_ipv4_prefix_zero_prefix_32_and_ipv6_ula() {
        assert!(prefix_contains("0.0.0.0/0", "0.0.0.0").unwrap());
        assert!(prefix_contains("0.0.0.0/0", "255.255.255.255").unwrap());
        assert!(prefix_contains("0.0.0.0/0", "8.8.8.8").unwrap());
        assert!(prefix_contains("10.1.2.3/0", "192.0.2.1").unwrap());
        assert!(!prefix_contains("0.0.0.0/0", "2001:db8::1").unwrap());
        assert!(prefix_contains("192.168.1.5/32", "192.168.1.5").unwrap());
        assert!(!prefix_contains("192.168.1.5/32", "192.168.1.4").unwrap());
        assert!(!prefix_contains("192.168.1.5/32", "192.168.1.6").unwrap());
        assert!(prefix_contains("192.168.1.50/24", "192.168.1.1").unwrap());
        assert!(!prefix_contains("192.168.1.50/24", "192.168.2.1").unwrap());
        assert!(prefix_contains("10.0.0.0/8", "10.0.0.0").unwrap());
        assert!(prefix_contains("10.0.0.0/8", "10.255.255.255").unwrap());
        assert!(!prefix_contains("10.0.0.0/8", "11.0.0.0").unwrap());
        assert!(!prefix_contains("10.0.0.0/8", "9.255.255.255").unwrap());
        assert!(prefix_contains("172.16.0.0/12", "172.16.0.0").unwrap());
        assert!(prefix_contains("172.16.0.0/12", "172.31.255.255").unwrap());
        assert!(!prefix_contains("172.16.0.0/12", "172.15.255.255").unwrap());
        assert!(!prefix_contains("172.16.0.0/12", "172.32.0.0").unwrap());
        assert!(prefix_contains("fc00::/7", "fc00::").unwrap());
        assert!(prefix_contains("fc00::/7", "fc00::1").unwrap());
        assert!(prefix_contains("fc00::/7", "fd12:3456:789a:1::1").unwrap());
        assert!(prefix_contains("fc00::/7", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap());
        assert!(!prefix_contains("fc00::/7", "fe00::").unwrap());
        assert!(!prefix_contains("fc00::/7", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap());
        assert!(prefix_contains("fe80::/10", "fe80::1").unwrap());
        assert!(prefix_contains("fe80::/10", "febf::1").unwrap());
        assert!(!prefix_contains("fe80::/10", "fec0::1").unwrap());
        assert!(prefix_contains("::/0", "2001:db8::1").unwrap());
        assert!(prefix_contains("::/0", "fd00::1").unwrap());
        assert!(!prefix_contains("::/0", "192.168.0.1").unwrap());
        for cidr in DEFAULT_SCOPE {
            let entry = parse_scope(cidr).unwrap();
            let prefix = cidr.split_once('/').unwrap().1;
            assert!(entry.canonical().ends_with(&format!("/{prefix}")), "{}", entry.canonical());
        }
        assert!(prefix_contains("10.0.0.0/33", "10.0.0.1").is_err());
        assert!(prefix_contains("fc00::/129", "fc00::1").is_err());
    }
}
