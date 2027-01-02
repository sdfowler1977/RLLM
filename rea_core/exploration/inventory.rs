//! The GAP-4 A2 device/asset inventory family (GAPS §7.3), over the ONE
//! existing exploration journal store (§7.4 — no second store). A scope
//! row binds a company to its entries; an asset row keys a host to a
//! scope, carries its attributes, the evidence links that mark it tested,
//! a retired flag (tombstone deletes append a row, never rewrite) and the
//! ingest provenance. The fold in object.rs presents the current state;
//! the journal keeps the history.
//!
//! The family is the device-scope surface of ARTEX add_company_scope /
//! list_companies_scope / add_assets_to_scope / delete_assets_by_host /
//! list_untested_assets and bbot ingest (the citations are re-pinned on
//! the lane card). REA's shape: every write validates at the journal
//! boundary and returns the appended row's digest; every read folds the
//! chain and reports the chain state beside it.

use super::journal;
use super::object::{
    load, next_offset, page_params, required_str, string_list, truncate_text, Asset, Scope,
};
use crate::Json;
use crate::Json::{Arr, Bool, Null};
use crate::plist::{self, n_i64, n_u64, obj, s, strings};
use crate::Result;
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------
// The row builders and the key normalizers.
// ---------------------------------------------------------------------------

/// One scope row as it reads from the fold.
fn scope_json(scope_id: &str, scope: &Scope) -> Json {
    obj(vec![
        ("scope_id", s(scope_id)),
        ("company", s(&scope.company)),
        ("entries", strings(&scope.entries)),
        ("reason", s(&scope.reason)),
    ])
}

/// The ingest provenance of an asset row, null when the row was not
/// ingested or its provenance was reset by a manual re-add.
fn source_json(source: &Option<super::object::Provenance>) -> Json {
    match source {
        Some(provenance) => obj(vec![
            ("digest", s(&provenance.digest)),
            ("parser", s(&provenance.parser)),
            ("at_ms", n_i64(provenance.at_ms)),
        ]),
        None => Null,
    }
}

/// One asset row as it reads from the fold.
fn asset_json(host: &str, asset: &Asset) -> Json {
    obj(vec![
        ("host", s(host)),
        (
            "scope_id",
            match &asset.scope_id {
                Some(scope_id) => s(scope_id),
                None => Null,
            },
        ),
        ("attributes", strings(&asset.attributes)),
        ("evidence", strings(&asset.evidence)),
        ("retired", Bool(asset.retired)),
        ("source", source_json(&asset.source)),
    ])
}

/// The scope id of a company: the normalized name — lowercase
/// alphanumerics, single hyphens between runs — bounded and validated as
/// a key. Re-adding the same company resolves to the same scope id, so
/// the fold merges rather than forks.
fn scope_slug(company: &str) -> Result<String> {
    let mut out = String::new();
    let mut pending_dash = false;
    for character in company.chars() {
        if character.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(character.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    if out.is_empty() {
        return Err(format!(
            "the company {company:?} normalizes to an empty scope id"
        ));
    }
    let bounded: String = out.chars().take(journal::MAX_KEY_LEN).collect();
    let bounded = bounded.trim_end_matches('-').to_owned();
    journal::validate_key("exploration scope id", &bounded)?;
    Ok(bounded)
}

/// One host argument: trimmed, lowercased and validated as a key. The
/// host is a key, never a path.
fn normalize_host(raw: &str) -> Result<String> {
    let host = raw.trim().to_ascii_lowercase();
    journal::validate_host("asset host", &host)?;
    Ok(host)
}

// ---------------------------------------------------------------------------
// The tools. One per obligation; the names are the TOOLS const of the lane.
// ---------------------------------------------------------------------------

/// scope_add_company (GAPS §7.3 A2; ARTEX add_company_scope): create or
/// update the scope row of one company — the company, the entries bound
/// to it and the reason the scope is attributed — and report the folded
/// row read back from the chain by the write. Re-adding the same company
/// merges its entries into the existing row instead of forking it; the
/// report names whether the row was created or merged.
pub(super) fn add_company(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let company = required_str(args, "company")?;
    let entries = string_list(args, "entries")?;
    let reason = required_str(args, "reason")?;
    let scope_id = scope_slug(&company)?;
    let view = load(&object_id)?;
    let existing = view.scopes.get(&scope_id).cloned();
    let mut merged = match &existing {
        Some(scope) => scope.entries.clone(),
        None => Vec::new(),
    };
    for entry in &entries {
        if !merged.contains(entry) {
            merged.push(entry.clone());
        }
    }
    let digest = journal::put_scope(&object_id, &scope_id, &company, &merged, &reason)?;
    // The report is the row read back from the chain, never a restatement
    // of the append.
    let after = load(&object_id)?;
    let scope = after
        .scopes
        .get(&scope_id)
        .cloned()
        .expect("the appended scope row must fold");
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("scope", scope_json(&scope_id, &scope)),
        ("created", Bool(existing.is_none())),
        ("merged", Bool(existing.is_some())),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}

/// scope_list_companies (GAPS §7.3 A2; ARTEX list_companies_scope): the
/// scope rows of one exploration object — each row carries the scope,
/// the company, its entries, the attribution reason, and the asset
/// roll-up for that scope (total, tested, untested, retired). The search
/// term narrows by company, scope id or entry. An absent object reads as
/// absent, never as an error.
pub(super) fn list_companies(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let search = plist::opt_str(args, "search")?.map(str::to_lowercase);
    let view = load(&object_id)?;
    let mut rows = Vec::new();
    for (scope_id, scope) in &view.scopes {
        plist::check_deadline()?;
        let matched = match &search {
            None => true,
            Some(term) => {
                scope.company.to_lowercase().contains(term)
                    || scope_id.to_lowercase().contains(term)
                    || scope
                        .entries
                        .iter()
                        .any(|entry| entry.to_lowercase().contains(term))
            }
        };
        if !matched {
            continue;
        }
        let mut total = 0usize;
        let mut tested = 0usize;
        let mut untested = 0usize;
        let mut retired = 0usize;
        for asset in view.assets.values() {
            if asset.scope_id.as_deref() != Some(scope_id.as_str()) {
                continue;
            }
            total += 1;
            if asset.retired {
                retired += 1;
            }
            if asset.evidence.is_empty() {
                untested += 1;
            } else {
                tested += 1;
            }
        }
        rows.push(obj(vec![
            ("scope", scope_json(scope_id, scope)),
            (
                "assets",
                obj(vec![
                    ("total", n_u64(total as u64)),
                    ("tested", n_u64(tested as u64)),
                    ("untested", n_u64(untested as u64)),
                    ("retired", n_u64(retired as u64)),
                ]),
            ),
        ]));
    }
    let total = rows.len();
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("present", Bool(view.present)),
        ("total", n_u64(total as u64)),
        ("companies", Arr(rows)),
        ("chain", view.chain_view()),
    ]))
}

/// scope_add_asset (GAPS §7.3 A2; ARTEX add_assets_to_scope): add or
/// update one asset — the host, the scope it is bound to (a scope the
/// object does not carry is refused), its attributes and the evidence
/// links that mark it tested. Re-adding a host upserts: attributes and
/// evidence merge, the retired flag clears, and the report names whether
/// the row was created or upserted.
pub(super) fn add_asset(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let host = normalize_host(&required_str(args, "host")?)?;
    let scope_id = match plist::opt_str(args, "scope_id")? {
        Some(scope_id) if !scope_id.is_empty() => Some(scope_id.to_owned()),
        _ => None,
    };
    let attributes = string_list(args, "attributes")?;
    let evidence = string_list(args, "evidence")?;
    let view = load(&object_id)?;
    if let Some(scope_id) = &scope_id {
        if !view.scopes.contains_key(scope_id) {
            return Err(format!(
                "the scope {scope_id:?} is not a scope of object {object_id:?}; add the company first"
            ));
        }
    }
    let existing = view.assets.get(&host).cloned();
    let mut merged_attributes = existing
        .as_ref()
        .map(|asset| asset.attributes.clone())
        .unwrap_or_default();
    for attribute in &attributes {
        if !merged_attributes.contains(attribute) {
            merged_attributes.push(attribute.clone());
        }
    }
    let mut merged_evidence = existing
        .as_ref()
        .map(|asset| asset.evidence.clone())
        .unwrap_or_default();
    for link in &evidence {
        if !merged_evidence.contains(link) {
            merged_evidence.push(link.clone());
        }
    }
    // The scope binding: an explicit argument rebinds; otherwise the
    // existing binding is kept (null for a new row).
    let effective_scope = match &scope_id {
        Some(scope_id) => Some(scope_id.as_str()),
        None => existing.as_ref().and_then(|asset| asset.scope_id.as_deref()),
    };
    // A manual re-add carries the existing provenance forward: the
    // ingest record of the row is not lost by touching it.
    let source = existing.as_ref().and_then(|asset| asset.source.as_ref()).map(
        |provenance| {
            (
                provenance.digest.clone(),
                provenance.parser.clone(),
                provenance.at_ms,
            )
        },
    );
    let digest = journal::put_asset(
        &object_id,
        &host,
        effective_scope,
        &merged_attributes,
        &merged_evidence,
        false,
        match &source {
            Some((digest, parser, at_ms)) => Some((digest.as_str(), parser.as_str(), *at_ms)),
            None => None,
        },
    )?;
    let after = load(&object_id)?;
    let asset = after
        .assets
        .get(&host)
        .cloned()
        .expect("the appended asset row must fold");
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("asset", asset_json(&host, &asset)),
        ("created", Bool(existing.is_none())),
        ("upserted", Bool(existing.is_some())),
        ("digest", s(&digest)),
        ("chain", after.chain_view()),
    ]))
}

/// scope_delete_assets_by_host (GAPS §7.3 A2; ARTEX
/// delete_assets_by_host): retire the assets under one host — the host
/// itself and every subdomain of it (a root domain retires its
/// children). A delete appends a retired row, never rewrites: the
/// journal keeps history and the fold presents the current state. The
/// report names every host retired and the digest of its tombstone row.
pub(super) fn delete_assets_by_host(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let host = normalize_host(&required_str(args, "host")?)?;
    let view = load(&object_id)?;
    let suffix = format!(".{host}");
    let matches: Vec<(&String, &Asset)> = view
        .assets
        .iter()
        .filter(|(_, asset)| {
            !asset.retired && (asset.host == host || asset.host.ends_with(&suffix))
        })
        .collect();
    let mut retired = Vec::new();
    for (host, asset) in &matches {
        plist::check_deadline()?;
        let digest = journal::put_asset(
            &object_id,
            host,
            asset.scope_id.as_deref(),
            &asset.attributes,
            &asset.evidence,
            true,
            asset
                .source
                .as_ref()
                .map(|provenance| {
                    (
                        provenance.digest.as_str(),
                        provenance.parser.as_str(),
                        provenance.at_ms,
                    )
                }),
        )?;
        retired.push(obj(vec![("host", s(host)), ("digest", s(&digest))]));
    }
    let after = load(&object_id)?;
    let retired_count = retired.len() as u64;
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("host", s(&host)),
        ("retired", Arr(retired)),
        ("retired_count", n_u64(retired_count)),
        ("chain", after.chain_view()),
    ]))
}

/// scope_list_untested_assets (GAPS §7.3 A2; ARTEX
/// list_untested_assets): the assets of one exploration object that carry
/// no evidence link yet — the untested inventory — ordered by host,
/// paged, and narrowed by scope and by host substring. A retired asset
/// is not untested inventory; it left the inventory. An absent object
/// reads as absent, never as an error.
pub(super) fn list_untested_assets(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let scope_filter = match plist::opt_str(args, "scope_id")? {
        Some(scope_id) if !scope_id.is_empty() => Some(scope_id.to_owned()),
        _ => None,
    };
    let search = plist::opt_str(args, "search")?.map(str::to_lowercase);
    let (offset, limit) = page_params(args)?;
    let view = load(&object_id)?;
    if let Some(scope_id) = &scope_filter {
        if !view.scopes.contains_key(scope_id) {
            return Err(format!(
                "the scope {scope_id:?} is not a scope of object {object_id:?}"
            ));
        }
    }
    let matched: Vec<(&String, &Asset)> = view
        .assets
        .iter()
        .filter(|(_, asset)| {
            !asset.retired
                && asset.evidence.is_empty()
                && scope_filter
                    .as_deref()
                    .map_or(true, |scope_id| asset.scope_id.as_deref() == Some(scope_id))
                && search
                    .as_deref()
                    .map_or(true, |term| asset.host.contains(term))
        })
        .collect();
    let total = matched.len();
    let rows: Vec<Json> = matched
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(host, asset)| asset_json(host, asset))
        .collect();
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("present", Bool(view.present)),
        ("total", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("assets", Arr(rows)),
        ("chain", view.chain_view()),
    ]))
}

// ---------------------------------------------------------------------------
// ingest_bbot_report: the bbot report ingest (GAPS §7.3; ARTEX
// ingest_bbot / bbot_ingest_tool). A JSONL report of bbot events: an
// event whose scope distance is zero and whose type is an asset type
// (DNS_NAME, IP_ADDRESS, OPEN_TCP_PORT, URL) becomes an asset row bound
// to the named scope; every other event becomes an observation node
// carrying its payload as data (Ruling 2: findings bind to nodes). The
// ingest is idempotent on re-ingest: the source digest is the SHA-256 of
// the report's own bytes, an asset that already carries it is skipped,
// and an observation whose evidence already carries the ingest tag is
// skipped. A report that is a symlink is refused.
// ---------------------------------------------------------------------------

const INGEST_PARSER: &str = "bbot-jsonl-v1";
const INGEST_ASSET_TYPES: [&str; 4] = ["DNS_NAME", "IP_ADDRESS", "OPEN_TCP_PORT", "URL"];

/// The host an event's data names: for a URL the authority host (scheme,
/// userinfo, port and path stripped; an IPv6 literal keeps its brackets),
/// for every other asset type the data as it stands.
fn asset_host_from(data: &str, event_type: &str) -> Option<String> {
    let data = data.trim();
    if data.is_empty() {
        return None;
    }
    if event_type == "URL" {
        let after = match data.find("://") {
            Some(index) => &data[index + 3..],
            None => data,
        };
        let authority = match after.find('/') {
            Some(index) => &after[..index],
            None => after,
        };
        let authority = match authority.rfind('@') {
            Some(index) => &authority[index + 1..],
            None => authority,
        };
        if authority.contains('[') {
            return Some(authority.to_owned());
        }
        let host = match authority.rfind(':') {
            Some(index)
                if authority[index + 1..].is_empty()
                    || authority[index + 1..].chars().all(|c| c.is_ascii_digit()) =>
            {
                // An empty port or a numeric port: strip it.
                &authority[..index]
            }
            // No port at all, or the suffix after the last colon is not a
            // numeric port: the whole authority is the host.
            _ => authority,
        };
        if host.is_empty() {
            return None;
        }
        return Some(host.to_owned());
    }
    Some(data.to_owned())
}

/// ingest_bbot_report (GAPS §7.3 A2; ARTEX ingest_bbot): ingest one
/// bbot JSONL report into one exploration object. The report's own bytes
/// are the source digest; the parser name is recorded beside it. In
/// scope, asset-shaped events become asset rows bound to the named
/// scope; the rest become observation nodes carrying their payload as
/// data. Re-ingesting the same report adds nothing: the asset's
/// provenance digest and the observation's ingest tag are the
/// idempotency keys. Lines that will not parse are counted, never hidden.
pub(super) fn ingest_bbot_report(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let object_id = required_str(args, "object_id")?;
    let path = required_str(args, "path")?;
    let scope_id = match plist::opt_str(args, "scope_id")? {
        Some(scope_id) if !scope_id.is_empty() => Some(scope_id.to_owned()),
        _ => None,
    };
    // The symlink guard: a report that is a link is refused; the bytes
    // must be the file's own.
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|error| format!("the report {path:?} could not be inspected: {error}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "the report {path:?} is a symlink; ingest_bbot_report reads regular files only"
        ));
    }
    if !meta.is_file() {
        return Err(format!("the report {path:?} is not a regular file"));
    }
    let bytes = plist::read_bytes(path.as_str(), journal::MAX_INGEST_BYTES)?;
    let source_digest = plist::sha256(&bytes);
    let text =
        String::from_utf8(bytes).map_err(|_| format!("the report {path:?} is not valid UTF-8"))?;
    let view = load(&object_id)?;
    if let Some(scope_id) = &scope_id {
        if !view.scopes.contains_key(scope_id) {
            return Err(format!(
                "the scope {scope_id:?} is not a scope of object {object_id:?}; add the company first"
            ));
        }
    }
    let ingest_tag = format!("bbot-ingest:{source_digest}");
    let at_ms = journal::now_ms();
    let mut assets_added = 0usize;
    let mut assets_skipped = 0usize;
    let mut findings_added = 0usize;
    let mut findings_skipped = 0usize;
    let mut skipped_lines = 0usize;
    let mut ingested_hosts: BTreeSet<String> = BTreeSet::new();
    let mut ingested_nodes: BTreeSet<String> = BTreeSet::new();
    for line in text.split('\n') {
        plist::check_deadline()?;
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.len() > journal::MAX_INGEST_LINE_BYTES {
            skipped_lines += 1;
            continue;
        }
        let event = match crate::parse_within(line, journal::MAX_INGEST_LINE_BYTES) {
            Ok(event) => event,
            Err(_) => {
                skipped_lines += 1;
                continue;
            }
        };
        // The event shape: a type (or event_type) and a data payload.
        let event_type = match event.get("type") {
            Ok(Json::Str(value)) => value.clone(),
            Ok(Json::Null) | Err(_) => match event.get("event_type") {
                Ok(Json::Str(value)) => value.clone(),
                _ => {
                    skipped_lines += 1;
                    continue;
                }
            },
            Ok(_) => {
                skipped_lines += 1;
                continue;
            }
        };
        let data = match event.get("data") {
            Ok(Json::Str(value)) => value.clone(),
            _ => String::new(),
        };
        let scope_distance = match event.get("scope_distance") {
            Ok(Json::Num(raw)) => raw.parse::<i64>().ok(),
            _ => None,
        };
        let in_scope = scope_distance == Some(0);
        if in_scope && INGEST_ASSET_TYPES.contains(&event_type.as_str()) {
            let host = match asset_host_from(&data, &event_type) {
                Some(host) => host.trim().to_ascii_lowercase(),
                None => {
                    skipped_lines += 1;
                    continue;
                }
            };
            if host.is_empty() || journal::validate_host("asset host", &host).is_err() {
                skipped_lines += 1;
                continue;
            }
            // Idempotency (GAPS §7.3): an asset that already carries
            // this report's digest is not re-ingested.
            let already = ingested_hosts.contains(&host)
                || view.assets.get(&host).map_or(false, |asset| {
                    asset
                        .source
                        .as_ref()
                        .map_or(false, |provenance| provenance.digest == source_digest)
                });
            if already {
                assets_skipped += 1;
                continue;
            }
            let attributes = vec![format!("event:{event_type}")];
            journal::put_asset(
                &object_id,
                &host,
                scope_id.as_deref(),
                &attributes,
                &[],
                false,
                Some((&source_digest, INGEST_PARSER, at_ms)),
            )?;
            ingested_hosts.insert(host);
            assets_added += 1;
        } else {
            // A candidate finding: an observation node carrying the
            // payload as data (Ruling 2: findings bind to nodes).
            let node_id = format!(
                "bbot-{}",
                &plist::sha256(format!("{event_type}|{data}").as_bytes())[..16]
            );
            let already = ingested_nodes.contains(&node_id)
                || view.nodes.get(&node_id).map_or(false, |node| {
                    node.evidence
                        .iter()
                        .any(|link| link == &ingest_tag)
                });
            if already {
                findings_skipped += 1;
                continue;
            }
            let note = truncate_text(
                &format!(
                    "bbot candidate finding (parser {INGEST_PARSER}, source {source_digest}): {data:?}"
                ),
                journal::MAX_NOTE_BYTES,
            );
            journal::put_node(
                &object_id,
                &node_id,
                "observation",
                "open",
                "none",
                &[ingest_tag.clone()],
                Some(&note),
            )?;
            ingested_nodes.insert(node_id);
            findings_added += 1;
        }
    }
    let after = load(&object_id)?;
    Ok(obj(vec![
        ("object", s(&object_id)),
        ("present", Bool(after.present)),
        ("source_digest", s(&source_digest)),
        ("parser", s(INGEST_PARSER)),
        (
            "assets",
            obj(vec![
                ("added", n_u64(assets_added as u64)),
                ("skipped", n_u64(assets_skipped as u64)),
            ]),
        ),
        (
            "findings",
            obj(vec![
                ("added", n_u64(findings_added as u64)),
                ("skipped", n_u64(findings_skipped as u64)),
            ]),
        ),
        ("skipped_lines", n_u64(skipped_lines as u64)),
        ("chain", after.chain_view()),
    ]))
}