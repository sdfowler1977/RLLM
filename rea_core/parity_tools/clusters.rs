//! cluster_artifacts — ports upstream
//! src/domain/artifactFamilyClustering.ts,
//! artifactFamilyClusteringIndex.ts and artifactFamilyClusteringLimits.ts.
//!
//! Groups two or more labelled artifact inventory members into families by
//! exact root content digest, classifies every unplaced member with its
//! blocker reason (never as "different"), and indexes byte-identified
//! content shared across members. Each member supplies inline inventory
//! Evidence resolved through the same authenticated pipeline the
//! compare_artifacts tool uses.
//!
//! Budgets bound processing: max_members (default 64, minimum 2),
//! max_index_nodes (default 250000) and max_working_bytes (default 256 MiB).
//! Offset and limit page families only; the member index is never paged away.

use crate::Json;
use crate::Json::{Arr, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};

use super::{n_u64, obj, s, strings, Out};
use crate::compare_artifacts::artifact::{inventory, Inventory};
use crate::compare_artifacts::evidence as ev;

const MAX_BUDGET: i64 = i64::MAX / 4;

const FIXED_LIMITATIONS: [&str; 6] = [
    "Content identity is measured; authorship, provenance and licensing are not.",
    "Identical content does not establish identical runtime behaviour or shared source.",
    "Members are comparable only through the inspection parameters each Evidence declares.",
    "A member absent from a family is described as unplaced with its reason, never as different.",
    "A re-packed container with identical members has no shared root digest, so it has no family; that relationship appears only in shared_members or partially_shared_members.",
    "A member whose root digest no other member shares has no family; it is counted in members_without_family and is not evidence of difference from any other member.",
];

struct Member {
    label: String,
    evidence_id: String,
    inventory: Inventory,
    reason: Option<String>,
}

struct IndexEntry {
    node: Json,
    formats: BTreeSet<String>,
    observations: Vec<(String, String)>,
}

/// declaresCompleteInventory: the inventory count chain closes and coverage
/// reports complete.
fn declares_complete(member: &Inventory) -> bool {
    member.complete && ev::text(&member.coverage, "status") == Some("complete")
}

fn coverage_scope(member: &Inventory) -> Option<&str> {
    ev::text(&member.coverage, "scope")
}

/// supportsByteIdentity: a node carries byte identity unless it is a
/// directory, or it is the root of a directory-rooted inventory.
fn supports_byte_identity(node: &Json, member: &Inventory) -> bool {
    if ev::text(node, "format") == Some("directory") {
        return false;
    }
    let root_id = ev::text(&member.manifest, "root_artifact_id").unwrap_or("");
    let root_format = ev::text(&member.manifest, "root_format").unwrap_or("");
    !(ev::text(node, "artifact_id") == Some(root_id) && root_format == "directory")
}

/// hasByteRootDigest: the inventory's root node exists, is not a directory,
/// and the manifest does not declare a directory root.
fn has_byte_root_digest(member: &Inventory) -> bool {
    if ev::text(&member.manifest, "root_format") == Some("directory") {
        return false;
    }
    let root_id = ev::text(&member.manifest, "root_artifact_id").unwrap_or("");
    member
        .nodes
        .get(root_id)
        .is_some_and(|node| ev::text(node, "format") != Some("directory"))
}

fn text_or_null(member: &Json, key: &str) -> Json {
    match ev::text(member, key) {
        Some(value) => s(value),
        None => Json::Null,
    }
}

fn member_row(member: &Member) -> Json {
    obj(vec![
        ("label", s(&member.label)),
        ("evidence_id", s(&member.evidence_id)),
        ("root_sha256", text_or_null(&member.inventory.manifest, "root_sha256")),
        ("manifest_id", text_or_null(&member.inventory.manifest, "manifest_id")),
        ("coverage_status", text_or_null(&member.inventory.coverage, "status")),
        ("coverage_scope", text_or_null(&member.inventory.coverage, "scope")),
    ])
}

fn index_row(node: &Json, formats: &BTreeSet<String>, observations: &[(String, String)]) -> Json {
    obj(vec![
        ("artifact_id", s(ev::text(node, "artifact_id").unwrap_or(""))),
        ("sha256", s(ev::text(node, "sha256").unwrap_or(""))),
        ("formats", strings(&formats.iter().cloned().collect::<Vec<_>>())),
        (
            "observations",
            Arr(
                observations
                    .iter()
                    .map(|(label, evidence_id)| {
                        obj(vec![("label", s(label)), ("evidence_id", s(evidence_id))])
                    })
                    .collect(),
            ),
        ),
        ("member_count", n_u64(observations.len() as u64)),
    ])
}

fn kind_of(json: &Json) -> &'static str {
    match json {
        Json::Str(_) => "text",
        Num(_) => "number",
        crate::Json::Bool(_) => "boolean",
        Arr(_) => "array",
        Obj(_) => "object",
        Json::Null => "null",
    }
}

pub fn run(args: &Json) -> Out {
    let members_value = match args.get("members") {
        Ok(Arr(items)) => items.clone(),
        Ok(other) => return Err(format!("members must be an array, found {}", kind_of(other))),
        Err(_) => return Err("members is required".into()),
    };
    if members_value.len() < 2 {
        return Err("members must hold at least two entries".into());
    }
    let examined = members_value.len();
    let mut labels: Vec<String> = Vec::with_capacity(examined);
    let mut evidence_jsons: Vec<Json> = Vec::with_capacity(examined);
    for (index, item) in members_value.iter().enumerate() {
        let fields = match item {
            Obj(fields) => fields,
            other => return Err(format!("members[{index}] must be an object, found {}", kind_of(other))),
        };
        let label = match fields.get("label") {
            Some(Str(value)) if !value.is_empty() => value.clone(),
            Some(Str(_)) => return Err(format!("members[{index}].label must be nonempty")),
            Some(other) => {
                return Err(format!(
                    "members[{index}].label must be text, found {}",
                    kind_of(other)
                ))
            }
            None => return Err(format!("members[{index}].label is required")),
        };
        let evidence = fields
            .get("evidence")
            .ok_or_else(|| format!("members[{index}].evidence is required"))?
            .clone();
        labels.push(label);
        evidence_jsons.push(evidence);
    }

    let minimum: i64 = match args.get("shared_member_minimum") {
        Ok(Num(raw)) => {
            let value = raw
                .parse::<i64>()
                .map_err(|_| "shared_member_minimum must be an integer")?;
            if value < 2 {
                return Err(format!("shared_member_minimum must be from 2 to {MAX_BUDGET}"));
            }
            value
        }
        Ok(Json::Null) | Err(_) => examined as i64,
        Ok(other) => {
            return Err(format!(
                "shared_member_minimum must be an integer, found {}",
                kind_of(other)
            ))
        }
    };
    let offset = crate::plist::opt_i64(args, "offset", 0, 0, MAX_BUDGET)?;
    let limit = crate::plist::opt_i64(args, "limit", 100, 1, MAX_BUDGET)?;
    let max_members = crate::plist::opt_i64(args, "max_members", 64, 2, MAX_BUDGET)?;
    let max_index_nodes = crate::plist::opt_i64(args, "max_index_nodes", 250_000, 1, MAX_BUDGET)?;
    let max_working_bytes =
        crate::plist::opt_i64(args, "max_working_bytes", 268_435_456, 1, MAX_BUDGET)?;

    if examined as i64 > max_members {
        return Err(format!(
            "Artifact clustering exceeds the max_members processing budget ({} of {})",
            examined, max_members
        ));
    }

    // Parse every member through the authenticated inventory pipeline and
    // record the placement blocker upstream computes (placementBlocker).
    let mut members: Vec<Member> = Vec::with_capacity(examined);
    let mut assembly_bytes: i64 = 0;
    for (index, label) in labels.iter().enumerate() {
        let side = format!("member[{index}]");
        let record = ev::resolve(&evidence_jsons[index]).map_err(|cause| format!("{side}: {cause}"))?;
        // The working-bytes budget estimates graph assembly; the canonical
        // serialization of each resolved Evidence is the measured size.
        assembly_bytes += ev::canonical_json(&record.value).len() as i64;
        let member_inventory = inventory(&record, &side)?;
        let reason = if !member_inventory.integrity_contradictions.is_empty() {
            Some("contradictory-integrity".to_string())
        } else if !declares_complete(&member_inventory) {
            Some("incomplete-inventory".to_string())
        } else {
            None
        };
        members.push(Member {
            label: label.clone(),
            evidence_id: record.id.clone(),
            inventory: member_inventory,
            reason,
        });
    }

    // comparableScope: a strict majority of coverage scopes becomes the
    // member scope; every member outside it is unplaced as
    // incomparable-coverage-scope unless it already carries a reason.
    let mut scope_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for member in &members {
        let scope = coverage_scope(&member.inventory).ok_or_else(|| {
            format!("member coverage scope is missing for {}", member.label)
        })?;
        *scope_counts.entry(scope).or_default() += 1;
    }
    let scopes: Vec<String> = scope_counts.keys().map(|key| (*key).to_owned()).collect();
    let majority_scope: Option<&str> = scopes
        .iter()
        .map(String::as_str)
        .find(|scope| scope_counts.get(*scope).copied().unwrap_or(0) * 2 > examined);
    if let Some(majority) = majority_scope {
        for member in &mut members {
            if coverage_scope(&member.inventory) != Some(majority) && member.reason.is_none() {
                member.reason = Some("incomparable-coverage-scope".to_string());
            }
        }
    }

    let complete: Vec<usize> = members
        .iter()
        .enumerate()
        .filter(|(_, member)| member.reason.is_none())
        .map(|(index, _)| index)
        .collect();

    // Unplaced members carry their blocker reason, never a difference claim.
    let mut unplaced: Vec<(String, String, Json)> = Vec::new();
    for member in &members {
        if let Some(reason) = &member.reason {
            let mut row = match member_row(member) {
                Obj(fields) => fields.into_iter().collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            row.push(("reason".to_owned(), s(reason)));
            unplaced.push((
                member.label.clone(),
                member.evidence_id.clone(),
                Json::Obj(row.into_iter().collect()),
            ));
        }
    }
    unplaced.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
    });
    let unplaced_rows: Vec<Json> = unplaced.into_iter().map(|(_, _, row)| row).collect();

    // Coverage counters run over every parsed member, not only the clustered.
    let mut complete_inventories = 0usize;
    let mut outside_member_scope = 0usize;
    let mut without_byte_root_digest = 0usize;
    for member in &members {
        if !declares_complete(&member.inventory) {
            continue;
        }
        complete_inventories += 1;
        if coverage_scope(&member.inventory) != majority_scope {
            outside_member_scope += 1;
        }
        if !has_byte_root_digest(&member.inventory) {
            without_byte_root_digest += 1;
        }
    }

    let family_eligible: Vec<&Member> = complete
        .iter()
        .map(|index| &members[*index])
        .filter(|member| has_byte_root_digest(&member.inventory))
        .collect();
    let uniqueness_complete = complete.len() == examined;

    // buildMemberIndex admission (admitArtifactFamilyIndex).
    let nodes_examined: usize = members
        .iter()
        .map(|member| member.inventory.nodes.len())
        .sum();
    let working_bytes: i64 = 4096
        + assembly_bytes
        + members.iter().map(|member| {
            member.inventory.nodes.len() as i64 * (1024 + 2 * member.label.len() as i64)
        }).sum::<i64>();
    if nodes_examined as i64 > max_index_nodes {
        return Err(format!(
            "Artifact clustering exceeds the max_index_nodes processing budget ({} of {})",
            nodes_examined, max_index_nodes
        ));
    }
    if working_bytes > max_working_bytes {
        return Err(format!(
            "Artifact clustering exceeds the max_working_bytes processing budget ({} of {})",
            working_bytes, max_working_bytes
        ));
    }

    // Omissions are counted whether or not the index is built: an unmeasured
    // count must never publish as an exact zero when the node cap fires or no
    // scope is settled.
    let mut nodes_without_byte_identity = 0usize;
    for member in &members {
        for node in member.inventory.nodes.values() {
            if !supports_byte_identity(node, &member.inventory) {
                nodes_without_byte_identity += 1;
            }
        }
    }

    let mut index: BTreeMap<String, IndexEntry> = BTreeMap::new();
    if majority_scope.is_some() {
        for member in &members {
            if coverage_scope(&member.inventory) != majority_scope {
                continue;
            }
            if member.reason.as_deref() == Some("contradictory-integrity") {
                continue;
            }
            for node in member.inventory.nodes.values() {
                if !supports_byte_identity(node, &member.inventory) {
                    continue;
                }
                let artifact_id = ev::text(node, "artifact_id").unwrap_or("").to_owned();
                let observation = (member.label.clone(), member.evidence_id.clone());
                match index.get_mut(&artifact_id) {
                    None => {
                        let mut formats = BTreeSet::new();
                        formats.insert(ev::text(node, "format").unwrap_or("").to_owned());
                        index.insert(
                            artifact_id,
                            IndexEntry {
                                node: node.clone(),
                                formats,
                                observations: vec![observation],
                            },
                        );
                    }
                    Some(entry) => {
                        entry
                            .formats
                            .insert(ev::text(node, "format").unwrap_or("").to_owned());
                        entry.observations.push(observation);
                    }
                }
            }
        }
    }

    let mut shared: Vec<Json> = Vec::new();
    let mut partially_shared: Vec<Json> = Vec::new();
    let mut singletons: Vec<Json> = Vec::new();
    let mut rows: Vec<(u64, String, Json)> = Vec::new();
    for entry in index.values() {
        let mut observations = entry.observations.clone();
        observations.sort();
        let artifact_id = ev::text(&entry.node, "artifact_id").unwrap_or("").to_owned();
        rows.push((
            observations.len() as u64,
            artifact_id,
            index_row(&entry.node, &entry.formats, &observations),
        ));
    }
    rows.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.cmp(&right.1))
    });
    for (count, _, row) in &rows {
        if *count == 1 {
            singletons.push(row.clone());
        } else if *count >= minimum as u64 {
            shared.push(row.clone());
        } else {
            partially_shared.push(row.clone());
        }
    }
    let unique_rows: Vec<Json> = if uniqueness_complete {
        singletons.clone()
    } else {
        Vec::new()
    };
    let unresolved_rows: Vec<Json> = if uniqueness_complete {
        Vec::new()
    } else {
        singletons.clone()
    };

    // buildFamilies: group byte-rooted complete members by root sha256; a
    // family holds more than one member.
    let mut groups: BTreeMap<String, Vec<&Member>> = BTreeMap::new();
    for member in &family_eligible {
        let digest = ev::text(&member.inventory.manifest, "root_sha256")
            .unwrap_or("")
            .to_owned();
        groups.entry(digest).or_default().push(member);
    }
    let mut placed_members = 0usize;
    let mut families: Vec<Json> = Vec::new();
    for (digest, group) in &groups {
        if group.len() < 2 {
            continue;
        }
        placed_members += group.len();
        let mut member_rows: Vec<(String, String, Json)> = group
            .iter()
            .map(|member| {
                (
                    member.label.clone(),
                    member.evidence_id.clone(),
                    member_row(member),
                )
            })
            .collect();
        member_rows.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.cmp(&right.1))
        });
        families.push(obj(vec![
            ("family_id", s(&format!("root-{digest}"))),
            ("tier", s("root-sha256")),
            (
                "basis",
                s("Identical root content digest; these members are byte-identical at the inspected root."),
            ),
            (
                "members",
                Arr(member_rows.into_iter().map(|(_, _, row)| row).collect()),
            ),
        ]));
    }

    let compared = complete.len();
    let status = if compared == 0 {
        "unknown"
    } else if compared == examined {
        "partitioned"
    } else {
        "partial"
    };
    let members_without_family = compared.saturating_sub(placed_members);
    let total_families = families.len();
    let page: Vec<Json> = families
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .collect();

    // clusteringLimitations: fixed disclosures, uniqueness disclosure, every
    // member's own limitations prefixed by its label, scope-divergence,
    // digest-provenance and index-exclusion disclosures, the shared threshold
    // disclosure, and the paging disclosure. Sorted and deduplicated.
    let mut limitations: Vec<String> =
        FIXED_LIMITATIONS.iter().map(|item| (*item).to_string()).collect();
    if !uniqueness_complete {
        limitations.push(
            "Unique members cannot be established while any selected inventory is incomplete, contradictory, or outside the comparable scope; observed shared content remains reported."
                .to_string(),
        );
    }
    for member in &members {
        for item in &member.inventory.limitations {
            limitations.push(format!("{}: {item}", member.label));
        }
    }
    if scopes.len() > 1 {
        match majority_scope {
            None => limitations.push(format!(
                "Members declare different inventory coverage scopes ({}) with no strict majority; nothing was clustered and no member is described as different.",
                scopes.join(", ")
            )),
            Some(majority) => limitations.push(format!(
                "Members declare different inventory coverage scopes ({}); only {majority} members were clustered.",
                scopes.join(", ")
            )),
        }
    }
    if without_byte_root_digest > 0 {
        limitations.push(format!(
            "{without_byte_root_digest} of {examined} members have a root digest derived from their inventory graph rather than the root's own bytes; that digest cannot support a byte-identity claim, so none of them is ever placed in a root-sha256 family."
        ));
    }
    if nodes_without_byte_identity > 0 {
        limitations.push(format!(
            "{nodes_without_byte_identity} directory nodes are excluded from the member index: their identity covers member names and child identities, not bytes, so it cannot support a shared or unique content claim."
        ));
    }
    if minimum <= examined as i64 {
        limitations.push(format!(
            "A member counts as shared only when it appears in at least {minimum} of {examined} members; members below that threshold are reported separately as partially shared, never dropped."
        ));
    }
    limitations.push(
        "Exhausting the returned page is not complete capture; every family remains addressable by paging."
            .to_string(),
    );
    limitations.sort();
    limitations.dedup();

    Ok(obj(vec![
        ("status", s(status)),
        (
            "summary",
            obj(vec![
                ("members_examined", n_u64(examined as u64)),
                ("families", n_u64(total_families as u64)),
                ("families_returned", n_u64(page.len() as u64)),
                ("shared_member_groups", n_u64(shared.len() as u64)),
                ("partially_shared_member_groups", n_u64(partially_shared.len() as u64)),
                (
                    "unique_members",
                    if uniqueness_complete {
                        n_u64(unique_rows.len() as u64)
                    } else {
                        Json::Null
                    },
                ),
                ("unresolved_member_groups", n_u64(unresolved_rows.len() as u64)),
                ("members_without_family", n_u64(members_without_family as u64)),
                ("members_with_complete_inventory", n_u64(complete_inventories as u64)),
                ("members_with_unknown_inventory", n_u64((examined - complete_inventories) as u64)),
                ("members_outside_member_scope", n_u64(outside_member_scope as u64)),
                ("members_without_byte_root_digest", n_u64(without_byte_root_digest as u64)),
            ]),
        ),
        ("families", Arr(page)),
        ("unplaced_members", Arr(unplaced_rows)),
        ("shared_members", Arr(shared)),
        ("partially_shared_members", Arr(partially_shared)),
        ("unique_members", Arr(unique_rows)),
        ("unresolved_members", Arr(unresolved_rows)),
        (
            "coverage",
            obj(vec![
                ("members_examined", n_u64(examined as u64)),
                ("members_with_complete_inventory", n_u64(complete_inventories as u64)),
                ("members_with_unknown_inventory", n_u64((examined - complete_inventories) as u64)),
                ("members_outside_member_scope", n_u64(outside_member_scope as u64)),
                ("members_without_byte_root_digest", n_u64(without_byte_root_digest as u64)),
                ("nodes_examined", n_u64(nodes_examined as u64)),
                ("nodes_without_byte_identity", n_u64(nodes_without_byte_identity as u64)),
                ("shared_member_minimum", n_u64(minimum as u64)),
                (
                    "member_scope",
                    match majority_scope {
                        Some(majority) => s(majority),
                        None => Json::Null,
                    },
                ),
                ("families_offset", n_u64(offset as u64)),
                ("families_limit", n_u64(limit as u64)),
            ]),
        ),
        ("limitations", strings(&limitations)),
    ]))
}

