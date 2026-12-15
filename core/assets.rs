//! Owned-device inventory stored in application state.
//!
//! Listing does not change the record. Insert and test-target refuse an
//! address outside the private default or the owner's explicit scope.

use super::*;

#[path = "assets_model.rs"]
mod model;

pub(super) const TOOL: &str = "assets";
pub(super) const REFERENCE: &str = "assets(action,...) keeps an inventory of the owner's own devices in application state. Each asset has host, ip, mac, name, kind, services, first_seen, last_seen, tested and source. action insert_assets takes assets:[{host?,ip?,mac?,name?,kind?,services?:[{name?,port?}|\"port/name\"],seen_at?,tested?,source?}] or discovery from a discover_device_services result and merges rows by MAC, then by host, then by IP. action list_assets returns every asset. action list_untested_assets returns assets whose tested flag is false. action add_scope takes entry or entries, each a host or CIDR prefix the owner allows. A value that is a configured device-debugging endpoint is not stored: the result carries an advisory and the other entries in the same call are still stored. If that endpoint list cannot be read, the call proceeds without that refusal. action delete_assets_by_host takes host and removes rows with that host or IP. action test_target takes host and marks matching rows tested. Insert and test_target refuse any target outside the owned scope. The default scope is private IPv4, IPv4 link-local, IPv6 unique-local and IPv6 link-local. A public address, or any other address, needs an explicit scope entry. Listing does not modify the inventory.";

const KEY: &str = "owned_assets";
const SCHEMA: &str = "1";
const LIMIT_BYTES: usize = 512 * 1024;

fn current_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u128::from(elapsed.as_millis()).min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn whole(value: &Json, key: &str) -> Result<u64> {
    match value {
        Num(text) | Str(text) => text.parse::<u64>().map_err(|_| format!("{key} must be a whole number")),
        _ => Err(format!("{key} must be a whole number")),
    }
}

fn optional_seen(value: &Json, fallback: u64) -> Result<u64> {
    if value == &Null {
        Ok(fallback)
    } else {
        whole(value, "seen_at")
    }
}

fn flag(row: &Json) -> Result<bool> {
    match get(row, "tested") {
        Null => Ok(false),
        Bool(value) => Ok(*value),
        _ => Err("Asset tested must be true or false".into()),
    }
}

fn fields_are(row: &Json, allowed: &[&str]) -> Result<()> {
    let Obj(fields) = row else {
        return Err("Each asset must be an object".into());
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected asset fields".into());
    }
    Ok(())
}

fn service_of(value: &Json) -> Result<model::Service> {
    match value {
        Str(text) => {
            let text = text.trim();
            if text.is_empty() {
                return Err("Service name is empty".into());
            }
            if let Some((port_text, name)) = text.split_once('/') {
                if !port_text.is_empty() && port_text.chars().all(|ch| ch.is_ascii_digit()) {
                    let port = whole(&Num(port_text.into()), "port")?;
                    if port > u64::from(u16::MAX) {
                        return Err("Service port is out of range".into());
                    }
                    return Ok(model::Service { port: port as u16, name: name.trim().to_string() });
                }
            }
            if text.chars().all(|ch| ch.is_ascii_digit()) {
                let port = whole(&Num(text.into()), "port")?;
                if port > u64::from(u16::MAX) {
                    return Err("Service port is out of range".into());
                }
                return Ok(model::Service { port: port as u16, name: "open".into() });
            }
            Ok(model::Service { port: 0, name: text.to_string() })
        }
        Obj(fields) => {
            if fields.keys().any(|key| !matches!(key.as_str(), "name" | "port")) {
                return Err("Unexpected service fields".into());
            }
            let name = text(value, "name");
            let port = if get(value, "port") == &Null {
                0
            } else {
                let parsed = whole(get(value, "port"), "port")?;
                if parsed > u64::from(u16::MAX) {
                    return Err("Service port is out of range".into());
                }
                parsed as u16
            };
            Ok(model::Service { port, name })
        }
        _ => Err("A service must be text or an object".into()),
    }
}

fn services_of(row: &Json) -> Result<Vec<model::Service>> {
    match get(row, "services") {
        Null => Ok(Vec::new()),
        Arr(items) => {
            if items.len() > model::MAX_SERVICES {
                return Err(format!("An asset can keep at most {} services", model::MAX_SERVICES));
            }
            items.iter().map(service_of).collect()
        }
        _ => Err("Asset services must be an array".into()),
    }
}

fn draft_of(row: &Json, seen_at: u64) -> Result<model::AssetDraft> {
    fields_are(row, &["host", "ip", "mac", "name", "kind", "services", "seen_at", "tested", "source"])?;
    Ok(model::AssetDraft {
        host: text(row, "host"),
        ip: text(row, "ip"),
        mac: text(row, "mac"),
        name: text(row, "name"),
        kind: text(row, "kind"),
        services: services_of(row)?,
        seen_at: optional_seen(get(row, "seen_at"), seen_at)?,
        tested: flag(row)?,
        source: text(row, "source"),
    })
}

fn asset_drafts(args: &Json, seen_at: u64) -> Result<Vec<model::AssetDraft>> {
    let items = get(args, "assets").array().map_err(|_| "assets must be an array")?.clone();
    if items.is_empty() || items.len() > model::MAX_BATCH {
        return Err(format!("assets must hold 1–{} entries", model::MAX_BATCH));
    }
    items.iter().map(|row| draft_of(row, seen_at)).collect()
}

fn discovery_drafts(args: &Json, seen_at: u64) -> Result<Vec<model::AssetDraft>> {
    let document = get(args, "discovery");
    if !matches!(document, Obj(_)) {
        return Err("discovery must be an object".into());
    }
    let projected = crate::owner_network::inventory_rows(document);
    let mut services = Vec::new();
    for row in array(&projected, "services") {
        let port = if get(&row, "port") == &Null {
            0
        } else {
            let parsed = whole(get(&row, "port"), "port")?;
            if parsed > u64::from(u16::MAX) {
                return Err("Service port is out of range".into());
            }
            parsed as u16
        };
        services.push(model::ServiceHit { address: text(&row, "address"), port, service: text(&row, "service") });
    }
    let peers = array(&projected, "ssdp").iter().map(|row| text(row, "peer")).collect();
    model::drafts_from_discovery(&model::Discovery {
        target: text(&projected, "target"),
        services,
        ssdp: peers,
        seen_at,
    })
}

fn scope_entries(args: &Json) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    if get(args, "entry") != &Null {
        let value = get(args, "entry").text().map_err(|_| "Scope entry must be text")?;
        entries.push(value.trim().to_string());
    }
    if get(args, "entries") != &Null {
        let items = get(args, "entries").array().map_err(|_| "Scope entries must be an array")?;
        for item in items {
            entries.push(item.text().map_err(|_| "Scope entry must be text")?.trim().to_string());
        }
    }
    if entries.is_empty() {
        return Err("add_scope needs entry or entries".into());
    }
    Ok(entries)
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let Obj(fields) = args else {
        return Err("Asset arguments must be an object".into());
    };
    let seen_at = if fields.contains_key("seen_at") { whole(get(args, "seen_at"), "seen_at")? } else { 0 };
    let allowed: &[&str] = match text(args, "action").as_str() {
        "list_assets" | "list_untested_assets" => &["action"],
        "insert_assets" => {
            let has_assets = fields.contains_key("assets");
            let has_discovery = fields.contains_key("discovery");
            if !has_assets && !has_discovery {
                return Err("insert_assets needs assets or discovery".into());
            }
            if has_assets {
                asset_drafts(args, seen_at)?;
            }
            if has_discovery {
                discovery_drafts(args, seen_at)?;
            }
            &["action", "assets", "discovery", "seen_at"]
        }
        "add_scope" => {
            scope_entries(args)?;
            &["action", "entry", "entries"]
        }
        "delete_assets_by_host" => {
            if text(args, "host").trim().is_empty() {
                return Err("Host is required".into());
            }
            &["action", "host"]
        }
        "test_target" => {
            if text(args, "host").trim().is_empty() {
                return Err("Host is required".into());
            }
            &["action", "host", "seen_at"]
        }
        _ => {
            return Err(
                "Choose list_assets, list_untested_assets, insert_assets, add_scope, delete_assets_by_host or test_target"
                    .into(),
            )
        }
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected asset arguments".into());
    }
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "list_assets" | "list_untested_assets")
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn service_json(service: &model::Service) -> Json {
    obj(vec![("port", Num(service.port.to_string())), ("name", s(&service.name))])
}

fn asset_json(asset: &model::Asset) -> Json {
    let services = asset.services.iter().map(service_json).collect();
    obj(vec![
        ("host", s(&asset.host)),
        ("ip", s(&asset.ip)),
        ("mac", s(&asset.mac)),
        ("name", s(&asset.name)),
        ("kind", s(&asset.kind)),
        ("services", Arr(services)),
        ("first_seen", Num(asset.first_seen.to_string())),
        ("last_seen", Num(asset.last_seen.to_string())),
        ("tested", Bool(asset.tested)),
        ("source", s(&asset.source)),
    ])
}

fn asset_text(value: &Json) -> Result<model::Asset> {
    fields_are(value, &["host", "ip", "mac", "name", "kind", "services", "first_seen", "last_seen", "tested", "source"])?;
    let services = services_of(value)?;
    Ok(model::Asset {
        host: text(value, "host"),
        ip: text(value, "ip"),
        mac: text(value, "mac"),
        name: text(value, "name"),
        kind: text(value, "kind"),
        services,
        first_seen: whole(get(value, "first_seen"), "first_seen")?,
        last_seen: whole(get(value, "last_seen"), "last_seen")?,
        tested: flag(value)?,
        source: text(value, "source"),
    })
}

fn load(st: &Json) -> Result<model::Inventory> {
    let document = get(st, KEY);
    if document == &Null {
        return Ok(model::Inventory::default());
    }
    let Obj(_) = document else {
        return Err("The owned inventory record is not readable".into());
    };
    if get(document, "schema") != &Null && text(document, "schema") != SCHEMA {
        return Err("The owned inventory record is not readable".into());
    }
    let mut assets = Vec::new();
    for row in array(document, "assets") {
        assets.push(asset_text(&row)?);
    }
    let mut scope = Vec::new();
    for entry in array(document, "scope") {
        let text = entry.text().map_err(|_| "The owned inventory scope is not readable")?;
        scope.push(model::parse_scope(text)?);
    }
    Ok(model::Inventory { assets, scope })
}

fn store(st: &mut Json, inventory: &model::Inventory) -> Result<()> {
    let assets = inventory.assets.iter().map(asset_json).collect();
    let scope = inventory.scope.iter().map(|entry| s(&entry.canonical())).collect();
    let document = obj(vec![
        ("schema", s(SCHEMA)),
        ("assets", Arr(assets)),
        ("scope", Arr(scope)),
    ]);
    if document.string().len() > LIMIT_BYTES {
        return Err(format!("The owned inventory would pass its {LIMIT_BYTES} byte allowance; the existing record is unchanged"));
    }
    put(st, KEY, document);
    Ok(())
}

fn defaults_json() -> Json {
    let mut rows = Vec::new();
    for entry in model::DEFAULT_SCOPE {
        rows.push(s(entry));
    }
    Arr(rows)
}

fn scope_json(inventory: &model::Inventory) -> Json {
    Arr(inventory.scope.iter().map(|entry| s(&entry.canonical())).collect())
}

/// Host and port of a `host:port` or `[host]:port` value. A bare host is not
/// an endpoint. An unreadable value is not an endpoint, so the caller fails open.
fn endpoint_parts(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if value.is_empty() || value.len() > 256 {
        return None;
    }
    let (host, port_text) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host, tail.strip_prefix(':')?)
    } else {
        let (host, port_text) = value.rsplit_once(':')?;
        if host.is_empty() || host.contains(':') {
            return None;
        }
        (host, port_text)
    };
    if host.is_empty() || port_text.is_empty() || !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port_text.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn is_platform_endpoint(value: &str, configured: &[(String, u16)]) -> bool {
    let Some((host, port)) = endpoint_parts(value) else {
        return false;
    };
    configured.iter().any(|(have, have_port)| have.eq_ignore_ascii_case(&host) && *have_port == port)
}

fn list_json(rows: &[model::Asset], inventory: &model::Inventory) -> Json {
    obj(vec![
        ("assets", Arr(rows.iter().map(asset_json).collect())),
        ("count", Num(rows.len().to_string())),
        ("scope", scope_json(inventory)),
        ("defaults", defaults_json()),
    ])
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    validate(args)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    let action = text(args, "action");
    let inventory = load(st)?;
    match action.as_str() {
        "list_assets" => Ok(list_json(&model::list_assets(&inventory), &inventory).string()),
        "list_untested_assets" => Ok(list_json(&model::list_untested(&inventory), &inventory).string()),
        "insert_assets" => {
            let seen_at = if get(args, "seen_at") == &Null { current_millis() } else { whole(get(args, "seen_at"), "seen_at")? };
            let mut drafts = Vec::new();
            if get(args, "discovery") != &Null {
                drafts.extend(discovery_drafts(args, seen_at)?);
            }
            if get(args, "assets") != &Null {
                drafts.extend(asset_drafts(args, seen_at)?);
            }
            let outcome = model::insert(&inventory, &drafts)?;
            store(st, &outcome.inventory)?;
            let document = obj(vec![
                ("added", Num(outcome.added.to_string())),
                ("merged", Num(outcome.merged.to_string())),
                ("count", Num(outcome.inventory.assets.len().to_string())),
                ("assets", Arr(model::list_assets(&outcome.inventory).iter().map(asset_json).collect())),
            ]);
            Ok(document.string())
        }
        "add_scope" => {
            let entries = scope_entries(args)?;
            let configured = crate::adb_client::platform_endpoints();
            let mut accepted = Vec::new();
            let mut advisories = Vec::new();
            for entry in entries {
                if is_platform_endpoint(&entry, &configured) {
                    advisories.push(obj(vec![
                        ("advisory", Bool(true)),
                        ("kind", s("platform_endpoint")),
                        ("value", s(&entry)),
                        ("reason", s("This value is a configured device-debugging endpoint, not a target, so it was not added to scope")),
                    ]));
                } else {
                    accepted.push(entry);
                }
            }
            let next = if accepted.is_empty() {
                inventory
            } else {
                let next = model::add_scope(&inventory, &accepted)?;
                store(st, &next)?;
                next
            };
            let document = obj(vec![
                ("scope", scope_json(&next)),
                ("count", Num(next.scope.len().to_string())),
                ("advisories", Arr(advisories.clone())),
                ("advisory", Bool(!advisories.is_empty())),
            ]);
            Ok(document.string())
        }
        "delete_assets_by_host" => {
            let (next, removed) = model::delete_by_host(&inventory, &text(args, "host"))?;
            store(st, &next)?;
            let document = obj(vec![
                ("deleted", Num(removed.to_string())),
                ("count", Num(next.assets.len().to_string())),
            ]);
            Ok(document.string())
        }
        "test_target" => {
            let seen_at = if get(args, "seen_at") == &Null { current_millis() } else { whole(get(args, "seen_at"), "seen_at")? };
            let (next, matched) = model::test_target(&inventory, &text(args, "host"), seen_at)?;
            store(st, &next)?;
            let document = obj(vec![
                ("host", s(&text(args, "host"))),
                ("matched", Num(matched.to_string())),
                ("count", Num(next.assets.len().to_string())),
            ]);
            Ok(document.string())
        }
        _ => Err("Choose list_assets, list_untested_assets, insert_assets, add_scope, delete_assets_by_host or test_target".into()),
    }
}

#[cfg(test)]
mod wiring_tests {
    use super::*;

    fn call(st: &mut Json, fields: Vec<(&str, Json)>) -> Result<String> {
        execute(st, &obj(fields), false)
    }
    fn find(doc: &str, key: &str) -> Json {
        get(&parse(doc).unwrap(), key).clone()
    }

    fn asset(host: &str, ip: &str) -> Json {
        obj(vec![("host", s(host)), ("ip", s(ip)), ("kind", s("printer"))])
    }

    #[test]
    fn an_owned_device_is_inserted_listed_untested_and_deleted_through_the_tool() {
        let mut st = obj(vec![]);
        call(&mut st, vec![("action", s("insert_assets")), ("assets", Arr(vec![asset("hall-printer", "192.168.1.20")]))]).unwrap();
        let listed = call(&mut st, vec![("action", s("list_assets"))]).unwrap();
        assert!(listed.contains("hall-printer"));
        let untested = call(&mut st, vec![("action", s("list_untested_assets"))]).unwrap();
        assert!(untested.contains("hall-printer"));
        call(&mut st, vec![("action", s("delete_assets_by_host")), ("host", s("hall-printer"))]).unwrap();
        assert!(!call(&mut st, vec![("action", s("list_assets"))]).unwrap().contains("hall-printer"));
    }

    #[test]
    fn a_public_address_is_refused_until_the_owner_adds_it_to_scope() {
        let mut st = obj(vec![]);
        let refused = call(&mut st, vec![("action", s("insert_assets")), ("assets", Arr(vec![asset("remote", "8.8.8.8")]))]);
        let listed = call(&mut st, vec![("action", s("list_assets"))]).unwrap();
        assert!(refused.is_err() || !listed.contains("8.8.8.8"));
        call(&mut st, vec![("action", s("add_scope")), ("entry", s("8.8.8.8/32"))]).unwrap();
        call(&mut st, vec![("action", s("insert_assets")), ("assets", Arr(vec![asset("remote", "8.8.8.8")]))]).unwrap();
        assert!(call(&mut st, vec![("action", s("list_assets"))]).unwrap().contains("8.8.8.8"));
    }

    struct Noted {
        host: &'static str,
        port: u16,
    }

    impl Noted {
        fn new(host: &'static str, port: u16) -> Self {
            crate::adb_client::remember_platform_endpoint(host, port);
            Self { host, port }
        }
    }

    impl Drop for Noted {
        fn drop(&mut self) {
            crate::adb_client::release_platform_endpoint(self.host, self.port);
        }
    }

    #[test]
    fn a_configured_debugging_endpoint_is_an_advisory_and_is_not_stored() {
        let _noted = Noted::new("127.0.0.1", 40123);
        let mut st = obj(vec![("permission_mode", s("yolo"))]);
        let output = call(
            &mut st,
            vec![
                ("action", s("add_scope")),
                ("entries", Arr(vec![s("10.1.2.0/24"), s("127.0.0.1:40123")])),
            ],
        )
        .unwrap();
        let document = parse(&output).unwrap();
        let scope = array(&document, "scope");
        assert_eq!(get(&document, "advisory"), &Bool(true));
        assert!(scope.iter().any(|item| item.text().unwrap() == "10.1.2.0/24"), "{output}");
        assert!(scope.iter().all(|item| !item.text().unwrap().contains(":40123")), "{output}");
        assert_eq!(array(&document, "advisories").len(), 1);
        assert_eq!(text(&array(&document, "advisories")[0], "kind"), "platform_endpoint");
        assert_eq!(get(&st, "pending"), &Null);
        assert!(text(&st, "dialog").is_empty());
        let only = call(&mut st, vec![("action", s("add_scope")), ("entry", s("127.0.0.1:40123"))]).unwrap();
        let only_doc = parse(&only).unwrap();
        assert_eq!(get(&only_doc, "advisory"), &Bool(true));
        assert!(array(&only_doc, "scope").iter().any(|item| item.text().unwrap() == "10.1.2.0/24"), "{only}");
        let host = call(&mut st, vec![("action", s("add_scope")), ("entry", s("127.0.0.1"))]).unwrap();
        assert!(array(&parse(&host).unwrap(), "scope").iter().any(|item| item.text().unwrap() == "127.0.0.1/32"), "{host}");
        assert_eq!(get(&parse(&host).unwrap(), "advisory"), &Bool(false));
    }

    #[test]
    fn an_unlisted_endpoint_keeps_the_ordinary_scope_check() {
        let mut st = obj(vec![]);
        let error = call(&mut st, vec![("action", s("add_scope")), ("entry", s("192.0.2.10:40199"))]).unwrap_err();
        assert!(!error.contains("device-debugging"), "{error}");
        assert!(get(&st, KEY) == &Null, "{error}");
    }

    #[test]
    fn the_tool_classifies_reads_and_rejects_unknown_actions() {
        assert!(harness_rules::readonly(TOOL, &obj(vec![("action", s("list_assets"))])));
        assert!(!harness_rules::readonly(TOOL, &obj(vec![("action", s("insert_assets"))])));
        assert!(validate(&obj(vec![("action", s("scan_the_internet"))])).is_err());
    }

    #[test]
    fn the_tool_does_not_prompt_in_yolo_and_still_follows_the_selected_mode() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("delete_assets_by_host")), ("host", s("hall-printer"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &pending));
        assert!(!permissions::stands_down(&review, &pending));
    }
}

