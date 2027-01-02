use super::*;

#[path = "application_versions.rs"]
mod application_versions;

static RECONSTRUCTION_MCP_TOOLS: &[&str] = &["verify_reconstruction", "compare_application_versions"];

pub(crate) fn reconstruction_lane() -> crate::LaneRecord {
    // Share the same tools and handler with linked discovery for pointer deduplication.
    crate::lane(RECONSTRUCTION_MCP_TOOLS, reconstruction_mcp_call)
}

fn reconstruction_mcp_call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "verify_reconstruction" => verify_reconstruction(args),
        "compare_application_versions" => application_versions::compare(args),
        _ => Err(format!("{tool} is not implemented by reconstruction workflows")),
    }
}

crate::register_lane!(RECONSTRUCTION_MCP_TOOLS, reconstruction_mcp_call);

const COVERAGE_REASONS: &[&str] = &[
    "surface-missing", "owner-missing", "owner-duplicate", "owner-path-missing",
    "owner-path-unknown", "owner-undistributed", "owner-distribution-unknown",
    "authority-routing-detected", "authority-routing-unknown", "disposition-not-allowed",
    "dependency-surface-missing", "claim-missing", "verifier-missing", "verifier-duplicate",
    "verifier-result-missing", "verifier-result-stale", "verifier-result-incompatible",
    "verifier-result-ambiguous", "verifier-failed", "verifier-unknown", "active-unknown",
    "active-contradiction", "package-proof-missing", "package-proof-failed", "package-proof-unknown",
];
const LEDGER_STATUSES: &[&str] = &["unowned", "characterized", "implemented", "verified", "contradicted", "blocked", "out-of-scope", "unknown"];
const LEDGER_LAYERS: &[&str] = &["cli", "protocol", "electron", "persistence", "process", "runtime", "packaging", "native-abi", "application", "other"];
const LEDGER_STATES: &[&str] = &["candidate", "observed", "reviewed", "unknown"];
const EVIDENCE_AUTHORITIES: &[&str] = &["shipped-artifact", "controlled-replay", "historical-reference", "external-service", "analyst-inference"];

fn arrays<'a>(value: &'a Json, field: &str) -> Result<&'a [Json]> {
    array(value, field).ok_or_else(|| format!("{field} must be an array"))
}

fn need_text<'a>(value: &'a Json, field: &str) -> Result<&'a str> {
    text(value, field).filter(|item| !item.is_empty()).ok_or_else(|| format!("{field} must be nonempty text"))
}

fn num(value: usize) -> Json { Num(value.to_string()) }
fn str_array(values: impl IntoIterator<Item = String>) -> Json { Arr(values.into_iter().map(|value| s(&value)).collect()) }
fn text_vec(value: &Json, field: &str) -> Vec<String> {
    array(value, field).unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect()
}

pub(super) fn evaluate_coverage(args: &Json) -> Result<Json> {
    let input = CoverageInput { coverage: args.get("coverage")?, boundary_id: text(args, "boundary_id").ok_or("Missing boundary_id")? };
    if !matches!(input.coverage, Obj(_)) { return Err("Expected an object".into()); }
    let evidence_bundle = get(input.coverage, "evidence_bundle");
    let bundle = authenticate_bundle(evidence_bundle)?;
    for field in ["artifacts", "surfaces", "owners", "claims", "verifier_contracts", "verifier_results", "residual_unknown_ids", "contradictions", "package_proofs", "boundaries"] { arrays(input.coverage, field)?; }
    let artifacts = arrays(input.coverage, "artifacts")?;
    let surfaces = arrays(input.coverage, "surfaces")?;
    let owners = arrays(input.coverage, "owners")?;
    let claims = arrays(input.coverage, "claims")?;
    let contracts = arrays(input.coverage, "verifier_contracts")?;
    let results = arrays(input.coverage, "verifier_results")?;
    let unknown_ids = arrays(input.coverage, "residual_unknown_ids")?;
    let contradictions = arrays(input.coverage, "contradictions")?;
    let proofs = arrays(input.coverage, "package_proofs")?;
    let boundaries = arrays(input.coverage, "boundaries")?;
    let boundary = boundaries.iter().find(|item| text(item, "boundary_id") == Some(input.boundary_id)).ok_or_else(|| format!("Unknown reconstruction boundary: {}", input.boundary_id))?;

    let artifact_by_id = unique_index(artifacts, "artifact_id", "artifacts")?;
    let surface_by_id = unique_index(surfaces, "surface_id", "surfaces")?;
    let claim_by_id = unique_index(claims, "claim_id", "claims")?;
    unique_index(contracts, "verifier_id", "verifier_contracts")?;
    unique_index(contradictions, "contradiction_id", "contradictions")?;
    unique_index(proofs, "proof_id", "package_proofs")?;

    for (index, surface) in surfaces.iter().enumerate() {
        let artifact_id = need_text(surface, "artifact_id")?;
        if !artifact_by_id.contains_key(artifact_id) { return Err(format!("Surface artifact is missing: {}", text(surface, "surface_id").unwrap_or(""))); }
        check_evidence_refs(surface, &bundle, &format!("surfaces[{index}].evidence_ids"))?;
    }
    for (index, artifact) in artifacts.iter().enumerate() { check_evidence_refs(artifact, &bundle, &format!("artifacts[{index}].evidence_ids"))?; }
    for (index, result) in results.iter().enumerate() { check_evidence_refs(result, &bundle, &format!("verifier_results[{index}].evidence_ids"))?; }
    for (index, contradiction) in contradictions.iter().enumerate() { check_evidence_refs(contradiction, &bundle, &format!("contradictions[{index}].evidence_ids"))?; }
    for (index, proof) in proofs.iter().enumerate() { check_evidence_refs(proof, &bundle, &format!("package_proofs[{index}].evidence_ids"))?; }
    let mut owners_by_surface: BTreeMap<String, Vec<&Json>> = BTreeMap::new();
    for (index, owner) in owners.iter().enumerate() {
        let id = need_text(owner, "surface_id")?;
        if !surface_by_id.contains_key(id) { return Err(format!("Owner surface is missing: {id}")); }
        owners_by_surface.entry(id.to_owned()).or_default().push(owner);
        let ownership = get(owner, "ownership");
        match text(ownership, "disposition") {
            Some("implemented") => {
                for field in ["owner_path", "owner_sha256", "path_state", "package_state", "authority_route"] { if !has(ownership, field) { return Err(format!("owners[{index}].ownership.{field} is missing")); } }
            }
            Some("external" | "non-goal") => { need_text(ownership, "rationale")?; }
            _ => return Err(format!("Owner disposition is invalid: {id}")),
        }
    }
    for (index, claim) in claims.iter().enumerate() {
        let claim_id = need_text(claim, "claim_id")?;
        for surface_id in text_vec(claim, "surface_ids") { if !surface_by_id.contains_key(&surface_id) { return Err(format!("Claim surface is missing: {claim_id}")); } }
        if arrays(claim, "surface_ids")?.is_empty() || arrays(claim, "required_dimensions")?.is_empty() { return Err(format!("Claim dimensions are empty: {claim_id}")); }
        let _ = index;
    }
    for contract in contracts {
        let base = object_without(contract, "contract_sha256")?;
        let expected = digest_json(&base)?;
        if text(contract, "contract_sha256") != Some(expected.as_str()) { return Err(format!("Verifier contract digest is invalid: {}", text(contract, "verifier_id").unwrap_or(""))); }
        for claim_id in text_vec(contract, "claim_ids") { if !claim_by_id.contains_key(&claim_id) { return Err(format!("Verifier claim is missing: {}", text(contract, "verifier_id").unwrap_or(""))); } }
    }
    let mut evidence_ids = BTreeSet::new();
    let mut unknown_heads: BTreeMap<String, &Json> = BTreeMap::new();
    for unknown in &bundle.unknowns {
        let id = text(unknown, "unknown_id").unwrap_or("").to_owned();
        let revision = u64_value(get(unknown, "revision")).unwrap_or(0);
        if unknown_heads.get(&id).is_none_or(|prior| u64_value(get(prior, "revision")).unwrap_or(0) < revision) { unknown_heads.insert(id, unknown); }
    }
    let evidence_by_id: BTreeMap<String, &Json> = bundle.records.iter().filter_map(|item| text(item, "evidence_id").map(|id| (id.to_owned(), item))).collect();
    let mut reasons = Vec::<Json>::new();
    let mut required_surface_ids = BTreeSet::<String>::new();
    let required_claim_ids: BTreeSet<String> = text_vec(boundary, "required_claim_ids").into_iter().collect();
    let mut missing_dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for id in text_vec(boundary, "required_surface_ids") { required_surface_ids.insert(id); }
    let mut claim_surface_ids = BTreeMap::<String, BTreeSet<String>>::new();
    for claim_id in &required_claim_ids {
        if let Some(claim) = claim_by_id.get(claim_id) {
            let mut pending: Vec<String> = text_vec(claim, "surface_ids");
            let mut reachable: BTreeSet<String> = pending.iter().cloned().collect();
            while let Some(surface_id) = pending.pop() {
                if let Some(surface) = surface_by_id.get(&surface_id) {
                    for dependency in text_vec(surface, "dependency_surface_ids") {
                        if !surface_by_id.contains_key(&dependency) { missing_dependencies.entry(dependency.clone()).or_default().insert(surface_id.clone()); }
                        if reachable.insert(dependency.clone()) { pending.push(dependency.clone()); }
                    }
                }
            }
            required_surface_ids.extend(reachable.iter().cloned());
            claim_surface_ids.insert(claim_id.clone(), reachable);
        }
    }
    let mut pending: Vec<String> = required_surface_ids.iter().cloned().collect();
    let mut at = 0usize;
    while at < pending.len() {
        let id = pending[at].clone(); at += 1;
        let Some(surface) = surface_by_id.get(&id) else { continue; };
        for dependency in text_vec(surface, "dependency_surface_ids") {
            if !surface_by_id.contains_key(&dependency) { missing_dependencies.entry(dependency.clone()).or_default().insert(id.clone()); }
            if required_surface_ids.insert(dependency.clone()) { pending.push(dependency); }
        }
    }
    let evidence_ids_for_surface = |surface: &Json| text_vec(surface, "evidence_ids");
    for id in &required_surface_ids {
        let Some(surface) = surface_by_id.get(id) else {
            if let Some(dependents) = missing_dependencies.get(id) {
                for dependent in dependents { add_reason(&mut reasons, "dependency-surface-missing", dependent, &format!("Declared dependency surface is absent: {id}")); }
            } else { add_reason(&mut reasons, "surface-missing", id, "Required surface is absent from the authoritative inventory."); }
            continue;
        };
        evidence_ids.extend(evidence_ids_for_surface(surface));
        let surface_owners = owners_by_surface.get(id).map(Vec::as_slice).unwrap_or(&[]);
        if surface_owners.is_empty() { add_reason(&mut reasons, "owner-missing", id, "Required surface has no reconstructed owner or explicit disposition."); continue; }
        if surface_owners.len() > 1 { add_reason(&mut reasons, "owner-duplicate", id, "Required surface has conflicting ownership declarations."); continue; }
        let ownership = get(surface_owners[0], "ownership");
        if text(ownership, "disposition") != Some("implemented") {
            let disposition = text(ownership, "disposition").unwrap_or("external");
            let allowed = text_vec(boundary, "allowed_dispositions");
            if !allowed.iter().any(|item| item == disposition) { add_reason(&mut reasons, "disposition-not-allowed", id, &format!("{disposition} is not allowed by this completion boundary.")); }
            continue;
        }
        for (field, expected, code, detail) in [
            ("path_state", "missing", "owner-path-missing", "Declared owner path is missing."),
            ("path_state", "unknown", "owner-path-unknown", "Declared owner path has not been checked."),
            ("package_state", "missing", "owner-undistributed", "Declared owner is absent from the distributable."),
            ("package_state", "unknown", "owner-distribution-unknown", "Owner distribution state is unknown."),
            ("authority_route", "detected", "authority-routing-detected", "Reconstructed owner routes into the authority."),
            ("authority_route", "unknown", "authority-routing-unknown", "Authority independence has not been established."),
        ] { if text(ownership, field) == Some(expected) { add_reason(&mut reasons, code, id, detail); } }
    }

    for claim_id in &required_claim_ids {
        let Some(claim) = claim_by_id.get(claim_id) else { add_reason(&mut reasons, "claim-missing", claim_id, "Required finite claim is absent."); continue; };
        let claim_contracts: Vec<&Json> = contracts.iter().filter(|contract| text_vec(contract, "claim_ids").iter().any(|id| id == claim_id)).collect();
        if claim_contracts.is_empty() { add_reason(&mut reasons, "verifier-missing", claim_id, "No verifier contract covers this claim."); continue; }
        if claim_contracts.len() > 1 { add_reason(&mut reasons, "verifier-duplicate", claim_id, "Multiple verifier contracts claim primary coverage."); continue; }
        let contract = claim_contracts[0];
        let verifier_id = text(contract, "verifier_id").unwrap_or("");
        let mut verifier_results: Vec<&Json> = results.iter().filter(|result| text(result, "verifier_id") == Some(verifier_id)).collect();
        if verifier_results.is_empty() { add_reason(&mut reasons, "verifier-result-missing", claim_id, "Verifier has no recorded result."); continue; }
        verifier_results.sort_by(|a,b| text(a,"observed_at").cmp(&text(b,"observed_at")));
        let latest_text = text(verifier_results.last().copied().unwrap_or(&Null), "observed_at").unwrap_or("");
        let latest: Vec<&Json> = verifier_results.into_iter().filter(|result| text(result,"observed_at") == Some(latest_text)).collect();
        for result in &latest { evidence_ids.extend(text_vec(result, "evidence_ids")); }
        if latest.iter().any(|candidate| !same_verifier_assessment(candidate,latest[0])) {
            add_reason(&mut reasons, "verifier-result-ambiguous", claim_id, "Latest verifier observations have conflicting assessment content."); continue;
        }
        let result = latest[0];
        let comparable = text_vec(result, "evidence_ids").iter().any(|id| evidence_by_id.get(id).is_some_and(|record| evidence_authority_qualifies(text(contract,"authority").unwrap_or(""), record)));
        if !comparable { add_reason(&mut reasons, "verifier-result-incompatible", claim_id, &format!("Latest verifier observation has no cited Evidence with comparable {} authority and confidence.", text(contract,"authority").unwrap_or("unknown"))); continue; }
        let dimensions = text_vec(claim, "required_dimensions");
        let result_dimensions = text_vec(result, "covered_dimensions");
        let contract_dimensions = text_vec(contract, "dimensions");
        let covered_claims=text_vec(result,"covered_claim_ids");let covered_dimensions=text_vec(result,"covered_dimensions");
        let mut compatible = text(result,"contract_sha256") == text(contract,"contract_sha256") && text(result,"normalization_sha256") == text(contract,"normalization_sha256") && covered_claims.contains(&claim_id.to_string()) && covered_claims.iter().all(|item|text_vec(contract,"claim_ids").contains(item)) && dimensions.iter().all(|item| result_dimensions.contains(item) && contract_dimensions.contains(item)) && covered_dimensions.iter().all(|item|contract_dimensions.contains(item)) && u64_value(get(result,"repeats")).unwrap_or(0) >= u64_value(get(contract,"minimum_repeats")).unwrap_or(u64::MAX);
        let declared_artifact_digests:BTreeSet<String>=artifacts.iter().filter_map(|item|text(item,"artifact_sha256").map(str::to_owned)).collect();
        let declared_owner_digests:BTreeSet<String>=owners.iter().filter_map(|item|text(get(item,"ownership"),"owner_sha256").map(str::to_owned)).collect();
        compatible &= text_vec(result,"artifact_sha256s").iter().all(|item|declared_artifact_digests.contains(item));
        compatible &= text_vec(result,"owner_sha256s").iter().all(|item|declared_owner_digests.contains(item));
        for surface_id in claim_surface_ids.get(claim_id).into_iter().flatten() {
            if let Some(surface)=surface_by_id.get(surface_id) {
                if let Some(artifact)=artifact_by_id.get(text(surface,"artifact_id").unwrap_or("")) {
                    if let Some(sha)=text(artifact,"artifact_sha256") { compatible &= text_vec(result,"artifact_sha256s").iter().any(|item|item==sha); }
                }
                for owner in owners_by_surface.get(surface_id).into_iter().flatten(){
                    if text(get(owner,"ownership"),"disposition")==Some("implemented") {
                        if let Some(sha)=text(get(owner,"ownership"),"owner_sha256") { compatible &= text_vec(result,"owner_sha256s").iter().any(|item|item==sha); }
                    }
                }
            }
        }
        if let Some(surface_set) = claim_surface_ids.get(claim_id) {
            for surface_id in surface_set {
                if let Some(surface) = surface_by_id.get(surface_id) {
                    if let Some(artifact) = artifact_by_id.get(text(surface,"artifact_id").unwrap_or("")) {
                        if let Some(sha) = text(artifact,"artifact_sha256") { compatible &= text_vec(result,"artifact_sha256s").iter().any(|item| item == sha); }
                    }
                }
            }
        }
        if !compatible { add_reason(&mut reasons, "verifier-result-incompatible", claim_id, "Latest verifier result does not match current artifacts, owners, dimensions, authority, normalization, repeats, or contract."); continue; }
        let (observed_ms, cutoff_ms) = (offset_millis(latest_text), now_millis().saturating_sub(u64_value(get(contract,"max_age_ms")).unwrap_or(1) as i64));
        if observed_ms.is_none_or(|time| time > now_millis() || time < cutoff_ms) { add_reason(&mut reasons, "verifier-result-stale", claim_id, "Latest compatible verifier result is stale."); continue; }
        match text(result,"status") { Some("fail") => add_reason(&mut reasons,"verifier-failed",claim_id,"Latest compatible verifier result failed."), Some("pass") => {}, Some(status) => add_reason(&mut reasons,"verifier-unknown",claim_id,&format!("Latest compatible verifier result is {status}.")), _ => add_reason(&mut reasons,"verifier-unknown",claim_id,"Latest compatible verifier result is unknown.") }
    }
    for id in unknown_ids {
        let Some(unknown_id) = id.text().ok() else { return Err("residual_unknown_ids must contain strings".into()); };
        let resolved = unknown_heads.get(unknown_id).is_some_and(|unknown| text(unknown,"status") == Some("resolved"));
        if !resolved && !text_vec(boundary,"allowed_unknown_ids").iter().any(|item| item == unknown_id) {
            if let Some(unknown) = unknown_heads.get(unknown_id) { evidence_ids.extend(text_vec(unknown,"supporting_evidence_ids")); evidence_ids.extend(text_vec(unknown,"contradicting_evidence_ids")); evidence_ids.extend(text_vec(unknown,"mutation_evidence_ids")); }
            add_reason(&mut reasons,"active-unknown",unknown_id,"Active residual unknown is not permitted by the completion boundary.");
        }
    }
    for contradiction in contradictions {
        if text(contradiction,"status") == Some("active") && (text_vec(contradiction,"surface_ids").iter().any(|id|required_surface_ids.contains(id)) || text_vec(contradiction,"claim_ids").iter().any(|id|required_claim_ids.contains(id))) {
            evidence_ids.extend(text_vec(contradiction,"evidence_ids"));
            add_reason(&mut reasons,"active-contradiction",text(contradiction,"contradiction_id").unwrap_or(""),"Active contradiction affects the completion boundary.");
        }
    }
    let needed_artifacts: BTreeSet<String> = required_surface_ids.iter().filter_map(|id| surface_by_id.get(id).and_then(|surface| artifact_by_id.get(text(surface,"artifact_id").unwrap_or(""))).and_then(|artifact|text(artifact,"artifact_sha256").map(str::to_owned))).collect();
    for kind_value in arrays(boundary,"required_package_proof_kinds")? {
        let kind = kind_value.text()?;
        let matching: Vec<&Json> = proofs.iter().filter(|proof| text(proof,"kind") == Some(kind)).collect();
        let applicable: Vec<&Json> = matching.iter().copied().filter(|proof| needed_artifacts.iter().all(|sha| text_vec(proof,"artifact_sha256s").iter().any(|item| item == sha)) && text_vec(proof,"evidence_ids").iter().any(|id| evidence_by_id.get(id).is_some_and(|record| package_authority_qualifies(kind,record)))).collect();
        evidence_ids.extend(applicable.iter().flat_map(|proof|text_vec(proof,"evidence_ids")));
        if applicable.iter().any(|proof| text(proof,"status") == Some("fail")) { add_reason(&mut reasons,"package-proof-failed",kind,"Required package or integration proof failed; all applicable outcomes are retained."); }
        else if !applicable.is_empty() && applicable.iter().all(|proof| text(proof,"status") == Some("pass")) {}
        else if !matching.is_empty() { if applicable.is_empty() { evidence_ids.extend(matching.iter().flat_map(|proof|text_vec(proof,"evidence_ids"))); } add_reason(&mut reasons,"package-proof-unknown",kind,"Required package or integration proof has unresolved or unqualified outcomes."); }
        else { add_reason(&mut reasons,"package-proof-missing",kind,"Required package or integration proof is missing."); }
    }
    reasons.sort_by(|left,right| {
        let a = format!("{}:{}",text(left,"code").unwrap_or(""),text(left,"subject_id").unwrap_or(""));
        let b = format!("{}:{}",text(right,"code").unwrap_or(""),text(right,"subject_id").unwrap_or("")); a.encode_utf16().cmp(b.encode_utf16())
    });
    let codes: Vec<String> = reasons.iter().filter_map(|reason|text(reason,"code").map(str::to_owned)).collect();
    let status = if reasons.is_empty() { "ready" } else if codes.iter().any(|code| ["verifier-failed","active-contradiction","authority-routing-detected","owner-path-missing","owner-undistributed","package-proof-failed"].contains(&code.as_str())) { "failed" } else if codes.iter().any(|code| ["verifier-result-stale","verifier-result-incompatible","verifier-result-ambiguous","verifier-unknown","active-unknown","owner-path-unknown","owner-distribution-unknown","authority-routing-unknown","package-proof-unknown"].contains(&code.as_str())) { "unknown" } else { "partial" };
    let probes: Vec<Json> = reasons.iter().map(|reason| {
        let code = text(reason,"code").unwrap_or("");
        let operation = if code.starts_with("owner-") || code.starts_with("authority-routing") { "reconcile_reconstruction_owner" } else if code.starts_with("verifier-") { "run_reconstruction_verifier" } else if code.starts_with("package-proof") { "verify_reconstruction_package" } else if code == "active-contradiction" { "resolve_contradiction" } else if code == "active-unknown" { "probe_residual_unknown" } else { "update_authoritative_inventory" };
        obj(vec![("operation",s(operation)),("subject_id",get(reason,"subject_id").clone()),("rationale",get(reason,"detail").clone())])
    }).collect();
    // The coverage answer is serialized through its declared output shape and
    // declares the reason vocabulary its evaluation draws on, so the answer
    // carries both the shape and the full code set its reasons can take.
    let shape = CoverageOutputShape {
        boundary_id: input.boundary_id.to_owned(),
        status: status.to_owned(),
        summary: obj(vec![("required_surfaces",num(required_surface_ids.len())),("required_claims",num(required_claim_ids.len())),("reasons",num(reasons.len()))]),
        reasons,
        recommended_probes: probes,
        evidence_ids: evidence_ids.into_iter().collect(),
    };
    Ok(obj(vec![
        ("boundary_id",s(&shape.boundary_id)),("status",s(&shape.status)),
        ("summary",shape.summary),
        ("reasons",Arr(shape.reasons)),("recommended_probes",Arr(shape.recommended_probes)),("evidence_ids",str_array(shape.evidence_ids)),
        ("reason_vocabulary",str_array(COVERAGE_REASONS.iter().map(|code| code.to_string()))),
    ]))
}

fn unique_index<'a>(items: &'a [Json], key: &str, label: &str) -> Result<BTreeMap<String, &'a Json>> {
    let mut result = BTreeMap::new();
    for item in items { let id=need_text(item,key)?; if result.insert(id.to_owned(),item).is_some() { return Err(format!("Duplicate reconstruction coverage {key}: {id} in {label}")); } }
    Ok(result)
}
fn check_evidence_refs(value: &Json, bundle: &Bundle, field: &str) -> Result<()> {
    let ids=arrays(value,"evidence_ids")?; let present:BTreeSet<&str>=bundle.records.iter().filter_map(|record|text(record,"evidence_id")).collect();
    for (index,id) in ids.iter().enumerate() { let id=id.text()?; if !present.contains(id) { return Err(format!("Coverage workspace Evidence is missing at {field}[{index}]: {id}")); } }
    Ok(())
}
fn same_verifier_assessment(left:&Json,right:&Json)->bool{
    let mut fields=Vec::new();
    for key in ["verifier_id","contract_sha256","status","normalization_sha256","repeats"]{fields.push((key,get(left,key).clone()));}
    for key in ["covered_claim_ids","covered_dimensions","artifact_sha256s","owner_sha256s"]{
        let mut items=text_vec(left,key);items.sort();items.dedup();fields.push((key,str_array(items)));
    }
    let left_projection=obj(fields);
    let mut fields=Vec::new();
    for key in ["verifier_id","contract_sha256","status","normalization_sha256","repeats"]{fields.push((key,get(right,key).clone()));}
    for key in ["covered_claim_ids","covered_dimensions","artifact_sha256s","owner_sha256s"]{
        let mut items=text_vec(right,key);items.sort();items.dedup();fields.push((key,str_array(items)));
    }
    canonical_json(&left_projection)==canonical_json(&obj(fields))
}
fn object_without(value: &Json, excluded: &str) -> Result<Json> {
    let Obj(fields)=value else{return Err("Expected object".into())};
    Ok(Obj(fields.iter().filter(|(key,_)| key.as_str()!=excluded).map(|(key,value)|(key.clone(),value.clone())).collect()))
}
fn add_reason(reasons: &mut Vec<Json>, code: &str, id: &str, detail: &str) { reasons.push(obj(vec![("code",s(code)),("subject_id",s(id)),("detail",s(detail))])); }
fn evidence_authority_qualifies(required: &str, evidence: &Json) -> bool {
    let authority=text(evidence,"authority").unwrap_or(""); let confidence=text(evidence,"confidence").unwrap_or("");
    let allowed=match required { "shipped-artifact"=>["shipped-artifact"].as_slice(),"controlled-replay"=>["controlled-replay"].as_slice(),"live-observation"=>["controlled-replay","external-service"].as_slice(),"external"=>["external-service"].as_slice(),_=>[].as_slice() };
    allowed.contains(&authority) && (confidence=="observed" || (required=="shipped-artifact" && confidence=="derived"))
}
fn package_authority_qualifies(kind: &str, evidence: &Json) -> bool {
    let required: &[&str]=match kind {"build"|"clean-install"|"runtime-routing"=> &["live-observation"],"package-contents"|"authority-independence"=> &["shipped-artifact","live-observation"],_=> &[]};
    let authority=text(evidence,"authority").unwrap_or(""); let confidence=text(evidence,"confidence").unwrap_or("");
    required.iter().any(|item| match *item {"live-observation"=>["controlled-replay","external-service"].contains(&authority) && confidence=="observed","shipped-artifact"=>authority=="shipped-artifact" && (confidence=="observed"||confidence=="derived"),_=>false})
}
fn now_millis() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis().min(i64::MAX as u128) as i64 }
fn offset_millis(value: &str) -> Option<i64> {
    let bytes=value.as_bytes(); if bytes.len()<20 {return None}
    let number=|start:usize,end:usize| -> Option<i64> { value.get(start..end)?.parse::<i64>().ok() };
    let (year,month,day,hour,minute,second)=(number(0,4)?,number(5,7)?,number(8,10)?,number(11,13)?,number(14,16)?,number(17,19)?);
    let mut millis=0i64; let mut tz=0i64;
    if bytes.get(19)==Some(&b'.') { let mut digits=0; for byte in bytes.iter().skip(20) { if !byte.is_ascii_digit(){break} if digits<3 {millis=millis*10+(*byte-b'0') as i64; digits+=1;} } while digits<3 {millis*=10;digits+=1;} }
    let tzpos=value.find(['+','-']).filter(|position| *position>=19);
    if let Some(position)=tzpos { let sign=if bytes[position]==b'+' {1}else{-1}; let hh=value.get(position+1..position+3)?.parse::<i64>().ok()?; let mm=value.get(position+4..position+6)?.parse::<i64>().ok()?; tz=sign*(hh*60+mm)*60_000; }
    else if !value.ends_with('Z') { return None; }
    let y=year-if month<=2 {1}else{0}; let era=if y>=0 {y}else{y-399}/400; let yoe=y-era*400; let mp=month+if month>2 {-3}else{9}; let doy=(153*mp+2)/5+day-1; let doe=yoe*365+yoe/4-yoe/100+doy; let days=era*146097+doe-719468;
    Some((((days*24+hour)*60+minute)*60+second)*1000+millis-tz)
}

fn comparison_source_ids(record: &Json) -> Result<Vec<String>> {
    fn side(parameters: &Json, single: &str, multiple: &str) -> Result<Vec<String>> {
        let one = if has(parameters, single) {
            Some(get(parameters, single).text().map_err(|_| "Comparison Evidence source ID is invalid")?.to_owned())
        } else { None };
        let many: Option<Vec<String>> = if has(parameters, multiple) {
            Some(array(parameters, multiple).ok_or("Comparison Evidence source IDs are invalid")?.iter()
                .map(|value| value.text().map(|id| id.to_owned()).map_err(|_| "Comparison Evidence source ID is invalid".to_owned()))
                .collect::<Result<Vec<String>>>()?)
        } else { None };
        if one.as_ref().is_some_and(|id| !is_prefixed_digest(id, "ev")) ||
            many.as_ref().is_some_and(|ids| ids.is_empty() || ids.iter().any(|id| !is_prefixed_digest(id, "ev"))) {
            return Err("Comparison Evidence source ID is invalid".into());
        }
        if let (Some(one), Some(many)) = (&one, &many) {
            if many.len() != 1 || many[0] != *one { return Err("Comparison Evidence source representations disagree".into()); }
        }
        let selected = one.map(|value| vec![value]).or(many).unwrap_or_default();
        if selected.is_empty() { return Err("Comparison Evidence omitted its source parameters".into()); }
        let unique: BTreeSet<&str> = selected.iter().map(String::as_str).collect();
        if unique.len() != selected.len() { return Err("Comparison Evidence repeats a source within one side".into()); }
        Ok(selected)
    }
    let parameters = get(record, "parameters");
    let left = side(parameters, "left_evidence_id", "left_evidence_ids")?;
    let right = side(parameters, "right_evidence_id", "right_evidence_ids")?;
    let mut expected = left.into_iter().chain(right).collect::<Vec<_>>();
    expected.sort();
    expected.dedup();
    let mut actual = text_vec(record, "evidence_links");
    actual.sort();
    actual.dedup();
    if expected != actual { return Err("Comparison Evidence closure disagrees with its source parameters".into()); }
    Ok(expected)
}

fn validate_comparison_evidence(record: &Json, operation: &str) -> Result<()> {
    let (predicate, provider_id, provider_name, provider_version, process_provider) = match operation {
        "compare_artifacts" => ("rea.artifact-comparison", "rea-artifact-comparison", "REA artifact comparison", "1", false),
        "compare_functions" => ("rea.function-comparison", "rea-function-comparison", "REA function comparison", "1", false),
        "compare_process_captures" => ("rea.process-comparison", "rea-process", "REA process capture", "3", true),
        _ => return Err("Static/runtime correlation requires comparison Evidence".into()),
    };
    let provider = get(record, "provider");
    let provider_matches = text(provider, "id") == Some(provider_id) &&
        text(provider, "version") == Some(provider_version) &&
        if process_provider { matches!(text(provider, "name"), Some("REA process capture" | "REA deterministic process harness")) }
        else { text(provider, "name") == Some(provider_name) };
    let identity = get(get(record, "subject"), "identity");
    if text(record, "predicate_type") != Some(predicate) || !provider_matches ||
        text(record, "confidence") != Some("derived") || text(record, "authority") != Some("analyst-inference") ||
        text(identity, "kind") != Some("unknown") || text(identity, "reason") != Some("derived-from-linked-evidence") {
        return Err("Comparison Evidence operation, predicate, provider, or citations disagree".into());
    }
    let source_ids = comparison_source_ids(record)?;
    let source_set: BTreeSet<&str> = source_ids.iter().map(String::as_str).collect();
    let result = get(record, "normalized_result");
    let mut nested = Vec::new();
    match operation {
        "compare_artifacts" => {
            let changes = arrays(result, "changes")?;
            for change in changes {
                if !matches!(text(change, "classification"), Some("added" | "removed" | "changed" | "unknown" | "contradiction")) || !need_text(change, "logical_path").is_ok() {
                    return Err("Artifact comparison Evidence result is invalid".into());
                }
                nested.extend(text_vec(change, "evidence_links"));
            }
            nested.extend(text_vec(result, "integrity_mismatch_evidence_ids"));
        }
        "compare_functions" => {
            for dimension in arrays(result, "dimensions")? {
                if !matches!(text(dimension, "status"), Some("unchanged" | "changed" | "unknown")) ||
                    !matches!(text(dimension, "conclusion_kind"), Some("derived_relationship" | "contradiction" | "unresolved_branch")) {
                    return Err("Function comparison Evidence result is invalid".into());
                }
                nested.extend(text_vec(dimension, "evidence_links"));
            }
        }
        "compare_process_captures" => {
            for dimension in ["terminal", "interaction", "exit", "filesystem", "process"] {
                if !matches!(text(result, dimension), Some("unchanged" | "added" | "removed" | "changed" | "truncated" | "unknown" | "contradiction")) {
                    return Err("Process comparison Evidence result is invalid".into());
                }
            }
        }
        _ => unreachable!(),
    }
    if nested.iter().any(|id| !source_set.contains(id.as_str())) {
        return Err("Comparison finding cites Evidence outside its top-level closure".into());
    }
    Ok(())
}

fn validate_correlation_mapping(mapping: &Json) -> Result<()> {
    if !keys_are(mapping, &["static", "runtime", "side_alignment", "hypothesis"]) {
        return Err("Provide valid static and runtime comparison Evidence and mappings.".into());
    }
    let static_ref = get(mapping, "static");
    if !keys_are(static_ref, &["comparison_evidence_id", "selector"]) ||
        !get(static_ref, "comparison_evidence_id").text().is_ok_and(|id| is_prefixed_digest(id, "ev")) {
        return Err("Provide valid static and runtime comparison Evidence and mappings.".into());
    }
    let selector = get(static_ref, "selector");
    match text(selector, "kind") {
        Some("artifact") if keys_are(selector, &["kind", "logical_path"]) && need_text(selector, "logical_path").is_ok() => {}
        Some("function") if keys_are(selector, &["kind", "dimension"]) && matches!(text(selector, "dimension"), Some("identity" | "pseudocode" | "assembly" | "comments" | "calls" | "references" | "strings_names" | "cfg" | "similarity")) => {}
        _ => return Err("Provide valid static and runtime comparison Evidence and mappings.".into()),
    }
    let runtime = get(mapping, "runtime");
    if !keys_are(runtime, &["comparison_evidence_id", "dimension"]) ||
        !get(runtime, "comparison_evidence_id").text().is_ok_and(|id| is_prefixed_digest(id, "ev")) ||
        !matches!(text(runtime, "dimension"), Some("terminal" | "interaction" | "exit" | "filesystem" | "process")) ||
        !matches!(text(mapping, "side_alignment"), Some("left_to_left" | "left_to_right")) {
        return Err("Provide valid static and runtime comparison Evidence and mappings.".into());
    }
    let hypothesis = get(mapping, "hypothesis");
    if !keys_are(hypothesis, &["statement", "expected_pattern"]) ||
        !text(hypothesis, "statement").is_some_and(|statement| !statement.trim().is_empty()) ||
        !matches!(text(hypothesis, "expected_pattern"), Some("cochanged" | "static_only" | "runtime_only" | "both_unchanged")) {
        return Err("Provide valid static and runtime comparison Evidence and mappings.".into());
    }
    Ok(())
}

pub(super) fn correlate(args: &Json) -> Result<Json> {
    let input=CorrelationInput { static_comparisons: arrays(args,"static_comparisons").map_err(|_|"Provide valid static and runtime comparison Evidence and mappings.")?, runtime_comparisons: arrays(args,"runtime_comparisons").map_err(|_|"Provide valid static and runtime comparison Evidence and mappings.")?, mappings: arrays(args,"mappings").map_err(|_|"Provide valid static and runtime comparison Evidence and mappings.")? };
    if input.static_comparisons.is_empty()||input.runtime_comparisons.is_empty()||input.mappings.is_empty(){return Err("Provide valid static and runtime comparison Evidence and mappings.".into());}
    let mut static_by=BTreeMap::<String,Json>::new(); let mut runtime_by=BTreeMap::<String,Json>::new();
    for (items,index,allowed,label) in [(input.static_comparisons,&mut static_by,&["compare_artifacts","compare_functions"][..],"static"),(input.runtime_comparisons,&mut runtime_by,&["compare_process_captures"][..],"runtime")] {
        for (position,record) in items.iter().enumerate() {
            let b=make_bundle(vec![record.clone()],Vec::new()); let parsed=authenticate_bundle(&b).map_err(|error|format!("{label}_comparisons[{position}]: {error}"))?;
            let record=parsed.records.into_iter().next().ok_or("Comparison Evidence has no record")?;
            let operation=text(&record,"operation").unwrap_or(""); if !allowed.contains(&operation) { return Err(if label=="static" {"Static/runtime correlation requires artifact or function comparison Evidence".into()} else {"Static/runtime correlation requires process comparison Evidence".into()}); }
            validate_comparison_evidence(&record, operation)?;
            let id=text(&record,"evidence_id").unwrap_or("").to_owned(); if index.insert(id,record).is_some(){return Err(format!("Static/runtime correlation rejects duplicate {label} comparison Evidence"));}
        }
    }
    let mut rows=Vec::<Json>::new(); let mut seen=BTreeSet::new();
    for (map_index,mapping) in input.mappings.iter().enumerate() {
        validate_correlation_mapping(mapping)?;
        let static_ref=get(mapping,"static"); let runtime_ref=get(mapping,"runtime"); let static_id=need_text(static_ref,"comparison_evidence_id")?; let runtime_id=need_text(runtime_ref,"comparison_evidence_id")?;
        let static_record=static_by.get(static_id).ok_or_else(||format!("Mapping references absent static comparison Evidence at mappings[{map_index}].static.comparison_evidence_id"))?;
        let runtime_record=runtime_by.get(runtime_id).ok_or_else(||format!("Mapping references absent runtime comparison Evidence at mappings[{map_index}].runtime.comparison_evidence_id"))?;
        let selector=get(static_ref,"selector"); let selector_kind=need_text(selector,"kind")?; let static_result=get(static_record,"normalized_result");
        let (static_status,conclusion,select_limits)=if selector_kind=="function" {
            if text(static_record,"operation")!=Some("compare_functions"){return Err("Function selector requires function comparison Evidence".into());}
            let dimension=need_text(selector,"dimension")?; let found=arrays(static_result,"dimensions")?.iter().find(|item|text(item,"dimension")==Some(dimension)).ok_or("Function comparison dimension missing")?;
            (need_text(found,"status")?.to_owned(),text(found,"conclusion_kind").unwrap_or("unresolved_branch").to_owned(),text_vec(found,"limitations"))
        } else if selector_kind=="artifact" {
            if text(static_record,"operation")!=Some("compare_artifacts"){return Err("Artifact selector requires artifact comparison Evidence".into());}
            let path=need_text(selector,"logical_path")?; let matched:Vec<&Json>=arrays(static_result,"changes")?.iter().filter(|item|text(item,"logical_path")==Some(path)).collect();
            if matched.len()!=1 {return Err("Artifact selector must resolve exactly one reported delta".into());}
            let status=text(matched[0],"classification").unwrap_or("unknown").to_owned();
            (status.to_owned(),if status=="contradiction" {"contradiction"} else if status=="unknown" {"unresolved_branch"} else {"derived_relationship"}.to_owned(),Vec::new())
        } else { return Err("Static selector kind must be artifact or function".into()); };
        let runtime_dimension=need_text(runtime_ref,"dimension")?; let runtime_status=text(get(runtime_record,"normalized_result"),runtime_dimension).ok_or_else(||format!("Runtime comparison does not report dimension {runtime_dimension}"))?;
        if !["unchanged","added","removed","changed","unknown","contradiction","truncated"].contains(&runtime_status){return Err(format!("Runtime comparison dimension {runtime_dimension} has an invalid status"));}
        let pattern=if static_status=="truncated"||runtime_status=="truncated" {"truncated"} else if static_status=="unknown"||runtime_status=="unknown"||static_status=="contradiction"||conclusion!="derived_relationship"||runtime_status=="contradiction" {"unknown"} else {let sc=static_status!="unchanged";let rc=runtime_status!="unchanged"; match (sc,rc){(true,true)=>"cochanged",(true,false)=>"static_only",(false,true)=>"runtime_only",_=>"both_unchanged"}};
        let expected=need_text(get(mapping,"hypothesis"),"expected_pattern")?; let classification=if pattern=="unknown"||pattern=="truncated" {"unresolved_branch"} else if pattern==expected {"hypothesis"} else {"contradiction"};
        let mut hypothesis=get(mapping,"hypothesis").clone();
        if let Obj(fields)=&mut hypothesis { if let Some(Str(statement))=fields.get_mut("statement") { *statement=statement.trim().to_owned(); } }
        let projection=obj(vec![("static",static_ref.clone()),("runtime",runtime_ref.clone()),("side_alignment",get(mapping,"side_alignment").clone()),("hypothesis",hypothesis.clone())]);
        let correlation_id=format!("cor_{}",digest_json(&projection)?); if !seen.insert(correlation_id.clone()){return Err("Static/runtime correlation rejects duplicate mappings".into());}
        let mut links=unique_links(&[static_record,runtime_record]); if let Some(id)=text(static_record,"evidence_id"){links.push(id.into())} if let Some(id)=text(runtime_record,"evidence_id"){links.push(id.into())} links.sort();links.dedup();
        let mut limits=text_vec(static_record,"limitations"); limits.extend(select_limits); limits.extend(text_vec(runtime_record,"limitations")); limits.extend(text_vec(get(runtime_record,"normalized_result"),"limitations")); limits.push("This correlation tests an explicit hypothesis and does not establish causality.".into()); limits.push("Side alignment is caller-declared and was not independently validated against source subjects or environments.".into()); limits.sort();limits.dedup();
        rows.push(obj(vec![("correlation_id",s(&correlation_id)),("static",obj(vec![("comparison_evidence_id",s(static_id)),("selector",get(static_ref,"selector").clone()),("status",s(&static_status)),("conclusion_kind",s(&conclusion))])),("runtime",obj(vec![("comparison_evidence_id",s(runtime_id)),("dimension",s(runtime_dimension)),("status",s(runtime_status))])),("side_alignment",get(mapping,"side_alignment").clone()),("hypothesis",hypothesis),("observed_pattern",s(pattern)),("classification",s(classification)),("evidence_links",str_array(links)),("limitations",str_array(limits))]));
    }
    rows.sort_by(|a,b|text(a,"correlation_id").cmp(&text(b,"correlation_id")));
    let contradictions=rows.iter().filter(|row|text(row,"classification")==Some("contradiction")).count(); let unresolved=rows.iter().filter(|row|text(row,"classification")==Some("unresolved_branch")).count();
    let truncated=rows.iter().any(|row|text(row,"observed_pattern")==Some("truncated"));
    let status=if truncated{"truncated"}else if unresolved>0{"unknown"}else if contradictions>0{"contradicted"}else{"correlated"};
    let mut links=rows.iter().flat_map(|row|text_vec(row,"evidence_links")).collect::<Vec<_>>();links.sort();links.dedup();
    let limitations=vec!["Mappings are caller-declared hypotheses; consistency does not establish causality.".to_owned(),"Only explicit mappings were evaluated; similar unmapped observations were not correlated.".to_owned()];
    // The correlation answer is serialized through its declared output shape.
    let shape=CorrelationOutputShape {
        status: status.to_owned(),
        summary: obj(vec![("hypotheses",num(rows.len().saturating_sub(contradictions+unresolved))),("contradictions",num(contradictions)),("unresolved",num(unresolved))]),
        correlations: obj(vec![("items",Arr(rows))]),
        evidence_links: links.clone(),
        limitations: limitations.clone(),
    };
    let result=obj(vec![("status",s(&shape.status)),("summary",shape.summary),("correlations",shape.correlations),("evidence_links",str_array(shape.evidence_links)),("limitations",str_array(shape.limitations))]);
    let bundle=current_bundle()?;
    let mut record_index: BTreeMap<String, &Json>=bundle.records.iter().filter_map(|record| text(record,"evidence_id").map(|id| (id.to_owned(), record))).collect();
    for record in static_by.values().chain(runtime_by.values()) {
        if let Some(id)=text(record,"evidence_id") { record_index.insert(id.to_owned(), record); }
    }
    let closure_ids=evidence_closure(&links,&record_index)?;
    let provider=obj(vec![("id",s("rea-static-runtime-correlation")),("name",s("REA static/runtime correlation")),("version",s("1"))]);
    let mut evidence=obj(vec![
        ("evidence_id",s("ev_0000000000000000000000000000000000000000000000000000000000000000")),
        ("evidence_format",Num("2".into())),
        ("subject",obj(vec![("identity",obj(vec![("kind",s("unknown")),("reason",s("derived-from-linked-evidence"))])),("name",Null),("local_path",Null)])),
        ("provider",provider),
        ("analysis_profile",Null),
        ("predicate_type",s("rea.static-runtime-correlation")),
        ("operation",s("correlate_static_and_runtime")),
        ("parameters",obj(vec![("mapping_count",num(input.mappings.len()))])),
        ("raw_result",Null),("normalized_result",result.clone()),
        ("confidence",s("inferred")),("authority",s("analyst-inference")),("environment",Null),
        ("limitations",get(&result,"limitations").clone()),("relationship_coverage",Null),
        ("locations",Arr(Vec::new())),("evidence_links",str_array(closure_ids)),
    ]);
    let evidence_id=super::evidence_id(&evidence);
    if let Obj(fields)=&mut evidence { fields.insert("evidence_id".into(), s(&evidence_id)); }
    super::validate_record(&evidence)?;
    let mut sources: Vec<Json>=static_by.values().chain(runtime_by.values()).cloned().collect();
    sources.push(evidence.clone());
    super::retain_session_evidence(sources, Vec::new())?;
    if status=="unknown"||status=="truncated" {
        let question=obj(vec![
            ("question",s(&format!("Does runtime behavior match the available static analysis? (Evidence {evidence_id})"))),
            ("severity",s("high")),("domain",s("static-runtime-correlation")),
            ("supporting_evidence_ids",str_array(vec![evidence_id])),("contradicting_evidence_ids",Arr(Vec::new())),
            ("required_authority",Null),("required_confidence",s("derived")),("required_environment",Null),
            ("recommended_probes",Arr(vec![obj(vec![("operation",s("capture_process_scenario")),("rationale",s("Repeat runtime observations and complete the mapped static comparison Evidence."))])])),
            ("relationships",Arr(Vec::new())),
        ]);
        let _recorded=crate::unknowns::call("record_unknown",&question);
    }
    Ok(evidence)
}

fn evidence_review_state(record:&Json)->&'static str {
    if original_authority_satisfied("process",record)||(text(record,"authority")==Some("external-service")&&text(record,"confidence")==Some("observed")){"observed"}else if text(record,"authority")==Some("shipped-artifact"){"candidate"}else{"reviewed"}
}

fn application_policy(kind:&str)->Option<(&'static str,&'static str,&'static str,&'static str,&'static [&'static str],bool)> {
    Some(match kind {
        "package"=> ("packaging","package-lifecycle","runtime","packaged-process",&["positive","negative","teardown"],false),
        "installer"=> ("packaging","installer","runtime","packaged-process",&["positive","negative","teardown"],false),
        "context-bridge-api"=> ("electron","context-bridge","runtime","renderer",&["positive","negative","malformed"],false),
        "ipc-channel"|"ipc-handler"=> ("electron","ipc","runtime","renderer",&["positive","negative","malformed"],false),
        "url-scheme"=> ("electron","url-scheme","runtime","packaged-process",&["positive","negative","malformed"],false),
        "endpoint"=> ("protocol","endpoint","runtime","protocol",&["positive","negative","malformed"],false),
        "storage"=> ("persistence","persistence","runtime","integration",&["positive","negative","malformed"],false),
        "worker"|"service-worker"=> ("process","worker-lifecycle","runtime","packaged-process",&["positive","cancellation","teardown"],false),
        "native-addon"=> ("native-abi","native-addon","static","native-abi",&["positive","negative"],false),
        "native-export"=> ("native-abi","native-export","static","native-abi",&["positive","negative"],false),
        "managed-pinvoke-import"=> ("native-abi","managed-pinvoke","static","native-abi",&["positive","negative"],false),
        "managed-native-implementation"=> ("native-abi","managed-native","static","native-abi",&["positive","negative"],false),
        _=>return None,
    })
}

fn semantic_policy(kind:&str)->Option<(&'static str,&'static str,&'static str,&'static str,&'static [&'static str],bool)> {
    Some(match kind {
        "child-process"=> ("process","child-process","runtime","packaged-process",&["positive","negative","cancellation","teardown"],false),
        "stdio"=> ("process","stdio","runtime","packaged-process",&["positive","negative","teardown"],false),
        "signal"=> ("process","signal","runtime","packaged-process",&["positive","cancellation","teardown"],false),
        "config-source"=> ("cli","configuration","runtime","integration",&["positive","negative","malformed"],true),
        "request"=> ("protocol","request","runtime","protocol",&["positive","negative","malformed"],true),
        "response"=> ("protocol","response","runtime","protocol",&["positive","negative","malformed"],true),
        "boundary"=> ("application","parser-boundary","runtime","integration",&["positive","negative","malformed"],true),
        "resource"=> ("persistence","resource-lifecycle","runtime","integration",&["positive","negative","teardown"],false),
        "event"=> ("runtime","event","runtime","packaged-process",&["positive","negative","cancellation"],false),
        "timer"=> ("runtime","timer","runtime","packaged-process",&["positive","cancellation","teardown"],false),
        "promise"=> ("runtime","promise-ownership","runtime","packaged-process",&["positive","negative","cancellation"],false),
        "task"=> ("runtime","task-lifecycle","runtime","packaged-process",&["positive","cancellation","teardown"],false),
        _=>return None,
    })
}

fn case_array(kinds:&[&str])->Json { Arr(kinds.iter().map(|kind|s(kind)).collect()) }

fn source_state(references:&[Json])->&'static str {
    if references.iter().any(|item|text(item,"state")==Some("observed")){"observed"}
    else if references.iter().any(|item|text(item,"state")==Some("candidate")){"candidate"}
    else if references.iter().any(|item|text(item,"state")==Some("reviewed")){"reviewed"}
    else{"unknown"}
}

fn obligation_id(key:&str)->Result<String> {
    Ok(format!("obl_{}",digest_json(&obj(vec![("schema",s("ReconstructionObligation")),("key",s(key))]))?))
}

fn generated_candidate(key:&str,title:&str,layer:&str,family:&str,original_authority:&str,proof_authority:&str,cases:&[&str],requires_parser:bool,target:Json,references:Vec<Json>,unknown_ids:Vec<String>)->Result<Json> {
    let id=obligation_id(key)?;
    let source=source_state(&references);
    let mut next=Vec::new();
    next.push(format!("Obtain {original_authority} authority for this finite {family} claim."));
    Ok(obj(vec![
        ("obligation_id",s(&id)),("obligation_version",Num("1".into())),("title",s(title)),("origin",s("generated")),
        ("application_layer",s(layer)),("family",s(family)),("target",target),
        ("authority_references",Arr(references)),("source_state",s(source)),("observed_cases",Arr(Vec::new())),
        ("required",Bool(true)),("required_case_kinds",case_array(cases)),("required_original_authority",s(original_authority)),
        ("required_fixture_authority",s(proof_authority)),("required_verifier_authority",s(proof_authority)),
        ("requires_parser_type",Bool(requires_parser)),("dependency_obligation_ids",Arr(Vec::new())),
        ("residual_unknown_ids",str_array(unknown_ids)),("unavailable_authority",Arr(Vec::new())),
        ("required_next_evidence",str_array(next)),("definitionCount",Num("1".into())),("disposition",s("active")),
    ]))
}

fn graph_reference(envelope:&Json,records:&BTreeMap<String,&Json>,graph_evidence:&Json,location:String)->Json {
    let linked=array(graph_evidence,"evidence_ids").unwrap_or(&[]).iter().filter_map(|item|item.text().ok()).find(|id|records.contains_key(*id)).unwrap_or_else(||text(envelope,"evidence_id").unwrap_or(""));
    let record=records.get(linked).copied().unwrap_or(envelope);
    let authority=text(graph_evidence,"authority").unwrap_or("");
    let state=if matches!(authority,"passive-cdp-runtime"|"controlled-replay")&&text(graph_evidence,"state")==Some("observed"){"observed"}
        else if matches!(text(graph_evidence,"state"),Some("unknown"|"unavailable")){"unknown"}else{"candidate"};
    obj(vec![("evidence_id",get(record,"evidence_id").clone()),("authority",get(record,"authority").clone()),("state",s(state)),("location",s(&location))])
}

fn add_candidate(candidates:&mut BTreeMap<String,Json>,candidate:Json)->Result<()> {
    let id=need_text(&candidate,"obligation_id")?.to_owned();
    let Some(current)=candidates.remove(&id) else { candidates.insert(id,candidate); return Ok(()); };
    let mut merged=match current {Obj(fields)=>fields,_=>return Err("Generated obligation candidate is invalid".into())};
    let incoming=match candidate {Obj(fields)=>fields,_=>return Err("Generated obligation candidate is invalid".into())};
    let mut refs=merged.get("authority_references").and_then(|value|value.array().ok()).cloned().unwrap_or_default();
    refs.extend(incoming.get("authority_references").and_then(|value|value.array().ok()).cloned().unwrap_or_default());
    refs.sort_by_key(canonical_json); refs.dedup_by(|a,b|canonical_json(a)==canonical_json(b));
    let mut observed=merged.get("observed_cases").and_then(|value|value.array().ok()).cloned().unwrap_or_default();
    observed.extend(incoming.get("observed_cases").and_then(|value|value.array().ok()).cloned().unwrap_or_default());
    observed.sort_by_key(canonical_json); observed.dedup_by(|a,b|canonical_json(a)==canonical_json(b));
    let mut unknowns=text_vec(&Obj(merged.clone()),"residual_unknown_ids"); unknowns.extend(text_vec(&Obj(incoming.clone()),"residual_unknown_ids")); unknowns.sort();unknowns.dedup();
    let mut unavailable=text_vec(&Obj(merged.clone()),"unavailable_authority");unavailable.extend(text_vec(&Obj(incoming.clone()),"unavailable_authority"));unavailable.sort();unavailable.dedup();
    let mut next=text_vec(&Obj(merged.clone()),"required_next_evidence");next.extend(text_vec(&Obj(incoming.clone()),"required_next_evidence"));next.sort();next.dedup();
    let generated_pair=text(&Obj(merged.clone()),"origin")==Some("generated")&&text(&Obj(incoming.clone()),"origin")==Some("generated");
    let count=u64_value(merged.get("definitionCount").unwrap_or(&Null)).unwrap_or(1)+if generated_pair{0}else{u64_value(incoming.get("definitionCount").unwrap_or(&Null)).unwrap_or(1)};
    merged.insert("authority_references".into(),Arr(refs.clone()));merged.insert("source_state".into(),s(source_state(&refs)));
    merged.insert("observed_cases".into(),Arr(observed));merged.insert("residual_unknown_ids".into(),str_array(unknowns));
    merged.insert("unavailable_authority".into(),str_array(unavailable));merged.insert("required_next_evidence".into(),str_array(next));
    merged.insert("definitionCount".into(),Num(count.to_string()));
    candidates.insert(id,Obj(merged));Ok(())
}

fn derive_candidates(bundle:&Bundle,records:&BTreeMap<String,&Json>,reviewed:&[Json])->Result<(Vec<Json>,Vec<String>)> {
    let mut candidates=BTreeMap::<String,Json>::new();let mut limitations=BTreeSet::<String>::new();
    for evidence in &bundle.records {
        let operation=text(evidence,"operation").unwrap_or("");
        if matches!(operation,"analyze_javascript_application"|"reconcile_javascript_runtime"|"project_managed_application_graph") {
            let result=get(evidence,"normalized_result");let graph=get(result,"graph");let graph_id=text(graph,"graph_id").unwrap_or("");
            let provider=get(evidence,"provider");
            let expected=match operation {"analyze_javascript_application"=>Some(("rea.javascript-application-analysis","rea-javascript-application","REA JavaScript application analyzer","1","shipped-artifact","derived")),"reconcile_javascript_runtime"=>Some(("rea.javascript-runtime-reconciliation","rea-javascript-runtime-reconciliation","REA JavaScript runtime reconciliation","1","analyst-inference","inferred"),),_=>Some(("rea.managed-application-graph","rea-dotnet-workflows","REA managed-code workflows","1","analyst-inference","inferred"))};
            let expected=expected.unwrap();
            let semantic = get(result,"semantic_graph");
            let semantic_valid = semantic == &Null || (graph_parsing::semantic_graph_valid(semantic)
                && text(semantic,"application_graph_id") == Some(graph_id)
                && text(semantic,"root_artifact_sha256") == text(result,"root_artifact_sha256"));
            if text(evidence,"predicate_type")!=Some(expected.0)||text(provider,"id")!=Some(expected.1)||text(provider,"name")!=Some(expected.2)||text(provider,"version")!=Some(expected.3)||text(evidence,"authority")!=Some(expected.4)||text(evidence,"confidence")!=Some(expected.5)||!graph_parsing::application_graph_valid(graph)||graph_id.is_empty()||!semantic_valid {
                limitations.insert(format!("Application Evidence {} could not generate candidates because it failed graph validation.",text(evidence,"evidence_id").unwrap_or("")));continue;
            }
            let root_sha=text(result,"root_artifact_sha256").or_else(||array(result,"static_layers").and_then(|layers|layers.iter().find(|item|text(item,"role")==Some("application"))).and_then(|layer|text(layer,"root_artifact_sha256"))).unwrap_or("");
            let graph_nodes=array(graph,"nodes").unwrap_or(&[]);
            for node in graph_nodes {
                let kind=text(node,"kind").unwrap_or("");
                let Some((layer,family,original_authority,proof_authority,cases,requires_parser))=application_policy(kind) else { if kind=="unknown" {limitations.insert(format!("Application graph {graph_id} contains unresolved node {}; reconstruction obligations remain unknown.",text(node,"node_id").unwrap_or("")));} continue; };
                let node_id=text(node,"node_id").unwrap_or("");if !is_prefixed_digest(node_id,"jag_node") {limitations.insert(format!("Application graph {graph_id} contains a malformed {kind} node; its reconstruction obligation remains unknown."));continue;}
                let observations=array(node,"observations").unwrap_or(&[]);if observations.is_empty(){limitations.insert(format!("Application graph {graph_id} node {node_id} has no validated observations."));continue;}
                let first=&observations[0];let title=text(first,"label").filter(|value|!value.trim().is_empty()).unwrap_or(" ");let title=if title==" "{format!("{kind} boundary")}else{title.trim().to_owned()};
                let references=observations.iter().map(|observation|graph_reference(evidence,records,get(observation,"evidence"),format!("{graph_id}/node/{node_id}/observation/{}",text(observation,"observation_id").unwrap_or("")))).collect();
                let key=format!("application:{node_id}:{family}");let target=obj(vec![("artifact_sha256",if is_digest(root_sha){s(root_sha)}else{Null}),("application_node_id",s(node_id)),("semantic_node_id",Null),("location",s(&format!("application-graph:{graph_id}/nodes/{node_id}")))]);
                let candidate=generated_candidate(&key,&title,layer,family,original_authority,proof_authority,cases,requires_parser,target,references,Vec::new())?;add_candidate(&mut candidates,candidate)?;
            }
            if text(get(graph,"coverage"),"status")!=Some("complete"){limitations.insert(format!("Application graph {graph_id} coverage is {}; omitted candidates remain unknown.",text(get(graph,"coverage"),"status").unwrap_or("unknown")));}
            let semantic=get(result,"semantic_graph");
            if matches!(semantic,Obj(_)) {
                let semantic_id=text(semantic,"graph_id").unwrap_or("");let contexts: BTreeMap<String,&Json>=array(semantic,"evidence_contexts").unwrap_or(&[]).iter().filter_map(|ctx|text(ctx,"context_id").map(|id|(id.to_owned(),ctx))).collect();
                let mut unknowns_by_node=BTreeMap::<String,Vec<String>>::new();
                for unknown in array(semantic,"unknowns").unwrap_or(&[]) {let family=text(unknown,"family").unwrap_or("unknown");let uid=text(unknown,"unknown_id").unwrap_or("");let detail=text(unknown,"detail").unwrap_or("unresolved semantic frontier");limitations.insert(format!("Semantic graph {semantic_id} contains unresolved {family} unknown {uid}: {detail}"));if let Some(node_id)=text(unknown,"node_id"){unknowns_by_node.entry(node_id.to_owned()).or_default().push(uid.to_owned());}}
                if text(get(semantic,"coverage"),"status")!=Some("complete"){limitations.insert(format!("Semantic graph {semantic_id} coverage is {}; omitted candidates remain unknown.",text(get(semantic,"coverage"),"status").unwrap_or("unknown")));}
                for limitation in text_vec(semantic,"limitations"){limitations.insert(format!("Semantic graph {semantic_id}: {limitation}"));}
                for node in array(semantic,"nodes").unwrap_or(&[]) {
                    let kind=text(node,"kind").unwrap_or("");let Some((layer,family,original_authority,proof_authority,cases,requires_parser))=semantic_policy(kind) else {continue;};
                    let node_id=text(node,"node_id").unwrap_or("");if !is_prefixed_digest(node_id,"jsrg_node"){limitations.insert(format!("Semantic graph {semantic_id} contains a malformed {kind} node; its reconstruction obligation remains unknown."));continue;}
                    let context_id=text(get(node,"evidence"),"context_id").unwrap_or("");let Some(context)=contexts.get(context_id).copied() else {limitations.insert(format!("Semantic graph {semantic_id} node {node_id} refers to absent Evidence context {context_id}."));continue;};
                    let fake=obj(vec![("authority",get(context,"authority").clone()),("state",get(context,"state").clone()),("evidence_ids",get(context,"evidence_ids").clone())]);
                    let reference=graph_reference(evidence,records,&fake,format!("{semantic_id}/node/{node_id}"));
                    let app_node=array(node,"application_node_ids").and_then(|ids|ids.first()).cloned().unwrap_or(Null);let label=text(node,"label").filter(|value|!value.trim().is_empty()).unwrap_or("");let title=if label.is_empty(){format!("{kind} semantic boundary")}else{label.trim().to_owned()};
                    let target=obj(vec![("artifact_sha256",get(get(node,"identity"),"artifact_sha256").clone()),("application_node_id",app_node),("semantic_node_id",s(node_id)),("location",s(&format!("semantic-graph:{semantic_id}/nodes/{node_id}")))]);
                    let candidate=generated_candidate(&format!("semantic:{node_id}:{family}"),&title,layer,family,original_authority,proof_authority,cases,requires_parser,target,vec![reference],unknowns_by_node.remove(node_id).unwrap_or_default())?;add_candidate(&mut candidates,candidate)?;
                }
            }
        }
        if text(evidence,"operation")==Some("capture_process_scenario")&&text(evidence,"predicate_type")==Some("rea.process-capture") {
            let provider=get(evidence,"provider");let valid_provider=text(provider,"id")==Some("rea-process")&&text(provider,"version")==Some("3")&&matches!(text(provider,"name"),Some("REA process capture"|"REA deterministic process harness"));
            if !valid_provider {limitations.insert(format!("Process Evidence {} has an unsupported provider; process lifecycle candidates remain unknown.",text(evidence,"evidence_id").unwrap_or("")));continue;}
            let capture=get(evidence,"normalized_result");let manifest=get(capture,"manifest");let executable=text(manifest,"executable_sha256").unwrap_or("");let scenario=text(manifest,"full_scenario_sha256").unwrap_or("");
            if !graph_parsing::process_capture_valid(capture){limitations.insert(format!("Process Evidence {} could not generate candidates because capture validation failed.",text(evidence,"evidence_id").unwrap_or("")));continue;}
            if !is_digest(executable)||!is_digest(scenario){limitations.insert(format!("Process capture {} has no validated executable artifact identity; packaged-process lifecycle obligation was not bound to an artifact.",text(evidence,"evidence_id").unwrap_or("")));continue;}
            let evidence_id=text(evidence,"evidence_id").unwrap_or("");let exit=get(capture,"exit");let mut observed=Vec::new();
            if text(exit,"reason")==Some("exited")&&(get(exit,"signal")==&Null||u64_value(get(exit,"signal")).is_some_and(|value|value==0))&&get(exit,"code")!=&Null {let kind=if u64_value(get(exit,"code")).unwrap_or(1)==0{"positive"}else{"negative"};observed.push(obj(vec![("kind",s(kind)),("evidence_id",s(evidence_id)),("location",s("/normalized_result/exit"))]));}
            observed.push(obj(vec![("kind",s("teardown")),("evidence_id",s(evidence_id)),("location",s("/normalized_result/settlement"))]));
            let id=obligation_id(&format!("process:{executable}:{scenario}"))?;let mut unavailable=Vec::new();for item in array(capture,"residual_unknowns").unwrap_or(&[]){let scope=text(item,"scope").unwrap_or("unknown scope");let reason=text(item,"reason").unwrap_or("unresolved process observation");unavailable.push(format!("{scope}: {reason}"));}unavailable.sort();unavailable.dedup();
            let candidate=obj(vec![("obligation_id",s(&id)),("obligation_version",Num("1".into())),("title",s("Captured packaged-process lifecycle")),("origin",s("generated")),("application_layer",s("process")),("family",s("packaged-process-lifecycle")),("target",obj(vec![("artifact_sha256",s(executable)),("application_node_id",Null),("semantic_node_id",Null),("location",s(&format!("/evidence/{evidence_id}/normalized_result")))])),("authority_references",Arr(vec![obj(vec![("evidence_id",s(evidence_id)),("authority",get(evidence,"authority").clone()),("state",s("observed")),("location",s("/normalized_result"))])])),("source_state",s("observed")),("observed_cases",Arr(observed)),("required",Bool(true)),("required_case_kinds",case_array(&["positive","negative","cancellation","teardown"])),("required_original_authority",s("process")),("required_fixture_authority",s("packaged-process")),("required_verifier_authority",s("packaged-process")),("requires_parser_type",Bool(false)),("dependency_obligation_ids",Arr(Vec::new())),("residual_unknown_ids",Arr(Vec::new())),("unavailable_authority",str_array(unavailable)),("required_next_evidence",if matches!(get(capture,"truncated"),Bool(true)){str_array(["Repeat the packaged-process capture without truncation.".to_owned()])}else{Arr(Vec::new())}),("definitionCount",Num("1".into())),("disposition",s("active"))]);
            add_candidate(&mut candidates,candidate)?;if matches!(get(capture,"truncated"),Bool(true)){limitations.insert(format!("Process Evidence {evidence_id} is truncated; absence and upper bounds remain unknown."));}
        }
    }
    for (index,review) in reviewed.iter().enumerate() {let id=need_text(review,"obligation_id")?;let refs=arrays(review,"review_evidence_ids")?;if refs.is_empty(){return Err(format!("reviewed_obligations[{index}].review_evidence_ids must not be empty"));}
        let mut authority_refs=Vec::new();for evidence_id in refs {let evidence_id=evidence_id.text()?;let evidence=records.get(evidence_id).ok_or_else(||format!("Reviewed obligation Evidence is missing: {evidence_id}"))?;authority_refs.push(obj(vec![("evidence_id",s(evidence_id)),("authority",get(evidence,"authority").clone()),("state",s(evidence_review_state(evidence))),("location",s(&format!("/evidence/{evidence_id}")))]));}
        authority_refs.sort_by(|a,b|text(a,"evidence_id").cmp(&text(b,"evidence_id")));
        let mut fields=match review {Obj(fields)=>fields.clone(),_=>return Err(format!("reviewed_obligations[{index}] must be an object"))};for key in ["review_evidence_ids","disposition"]{fields.remove(key);}
        fields.insert("origin".into(),s("reviewed"));fields.insert("authority_references".into(),Arr(authority_refs));fields.insert("source_state".into(),s("reviewed"));fields.insert("observed_cases".into(),Arr(Vec::new()));fields.insert("definitionCount".into(),Num("1".into()));fields.insert("disposition".into(),get(review,"disposition").clone());
        add_candidate(&mut candidates,Obj(fields))?;let _=id;
    }
    Ok((candidates.into_values().collect(),limitations.into_iter().collect()))
}

fn stable_id(value:&str)->bool {
    let mut bytes=value.bytes();bytes.next().is_some_and(|byte|byte.is_ascii_alphabetic())&&bytes.all(|byte|byte.is_ascii_alphanumeric()||b"._:/-".contains(&byte))
}
fn enum_text(value:&Json,key:&str,accepted:&[&str])->bool { text(value,key).is_some_and(|item|accepted.contains(&item)) }
fn validate_observed_case(value:&Json)->bool { keys_are(value,&["kind","evidence_id","location"])&&enum_text(value,"kind",&["positive","negative","malformed","cancellation","teardown"])&&text(value,"evidence_id").is_some_and(|id|is_prefixed_digest(id,"ev"))&&nonempty(text(value,"location")) }
fn validate_binding(value:&Json)->bool {
    if !keys_are(value,&["obligation_id","owner","parser_type","original_cases","fixtures","verifier"])||!text(value,"obligation_id").is_some_and(stable_id){return false;}
    let owner=get(value,"owner");if !keys_are(owner,&["module_path","symbol","owner_sha256"])||!nonempty(text(owner,"module_path"))||!nonempty(text(owner,"symbol"))||!is_digest(text(owner,"owner_sha256").unwrap_or("")){return false;}
    let parser=get(value,"parser_type");if parser!=&Null&&(!keys_are(parser,&["parser","schema","domain_type"])||["parser","schema","domain_type"].iter().any(|field|!nonempty(text(parser,field)))){return false;}
    if !array(value,"original_cases").is_some_and(|items|items.iter().all(validate_observed_case)){return false;}
    if !array(value,"fixtures").is_some_and(|items|items.iter().all(|fixture|keys_are(fixture,&["fixture_id","case_kind","authority","evidence_ids"])&&text(fixture,"fixture_id").is_some_and(stable_id)&&enum_text(fixture,"case_kind",&["positive","negative","malformed","cancellation","teardown"])&&enum_text(fixture,"authority",&["unit","integration","protocol","renderer","packaged-process","native-abi","live-observation","external"])&&array(fixture,"evidence_ids").is_some_and(|ids|!ids.is_empty()&&ids.iter().all(|id|id.text().is_ok_and(|item|is_prefixed_digest(item,"ev")))))){return false;}
    let verifier=get(value,"verifier");if verifier==&Null{return true;}
    keys_are(verifier,&["verifier_id","claim_id","command","authority","status","result_evidence_id","enumerated_obligation_ids","nondeterminism"])&&text(verifier,"verifier_id").is_some_and(stable_id)&&text(verifier,"claim_id").is_some_and(stable_id)&&nonempty(text(verifier,"command"))&&enum_text(verifier,"authority",&["unit","integration","protocol","renderer","packaged-process","native-abi","live-observation","external"])&&enum_text(verifier,"status",&["pass","fail","unknown","unsupported","skipped"])&&text(verifier,"result_evidence_id").is_some_and(|id|is_prefixed_digest(id,"ev"))&&array(verifier,"enumerated_obligation_ids").is_some_and(|ids|!ids.is_empty()&&ids.iter().all(|id|id.text().is_ok_and(stable_id)))&&keys_are(get(verifier,"nondeterminism"),&["mode","specification"])&&enum_text(get(verifier,"nondeterminism"),"mode",&["total-order","partial-order","finite-traces"])&&nonempty(text(get(verifier,"nondeterminism"),"specification"))
}
fn validate_manifest(value:&Json)->Result<(&[Json],&[Json])> {
    if !keys_are(value,&["bindings","contradictions"]){return Err("Provide valid reviewed obligations and a reconstruction manifest.".into());}
    let bindings=arrays(value,"bindings")?;let contradictions=arrays(value,"contradictions")?;
    if !bindings.iter().all(validate_binding)||!contradictions.iter().all(|item|keys_are(item,&["obligation_id","evidence_ids"])&&text(item,"obligation_id").is_some_and(stable_id)&&array(item,"evidence_ids").is_some_and(|ids|ids.len()>=2&&ids.iter().all(|id|id.text().is_ok_and(|id|is_prefixed_digest(id,"ev"))))){return Err("Provide valid reviewed obligations and a reconstruction manifest.".into());}
    Ok((bindings,contradictions))
}
fn validate_reviewed_obligation(value:&Json)->bool {
    let required=["obligation_id","obligation_version","title","application_layer","family","target","required","required_case_kinds","required_original_authority","required_fixture_authority","required_verifier_authority","requires_parser_type","dependency_obligation_ids","residual_unknown_ids","unavailable_authority","required_next_evidence","disposition","review_evidence_ids"];
    if !keys_are(value,&required)||!text(value,"obligation_id").is_some_and(stable_id)||u64_value(get(value,"obligation_version")).is_none_or(|version|version==0)||!nonempty(text(value,"title"))||!enum_text(value,"application_layer",&LEDGER_LAYERS)||!nonempty(text(value,"family"))||!matches!(get(value,"required"),Bool(_))||!enum_text(value,"required_original_authority",&["static","runtime","process","external"])||!enum_text(value,"required_fixture_authority",&["unit","integration","protocol","renderer","packaged-process","native-abi","live-observation","external"])||!enum_text(value,"required_verifier_authority",&["unit","integration","protocol","renderer","packaged-process","native-abi","live-observation","external"])||!matches!(get(value,"requires_parser_type"),Bool(_))||!enum_text(value,"disposition",&["active","blocked","out-of-scope"]){return false;}
    let target=get(value,"target");let sha=get(target,"artifact_sha256");let app=text(target,"application_node_id");let sem=text(target,"semantic_node_id");
    if !keys_are(target,&["artifact_sha256","application_node_id","semantic_node_id","location"])||!(sha==&Null||sha.text().is_ok_and(is_digest))||!(get(target,"application_node_id")==&Null||app.is_some_and(|id|is_prefixed_digest(id,"jag_node")))||!(get(target,"semantic_node_id")==&Null||sem.is_some_and(|id|is_prefixed_digest(id,"jsrg_node")))||!nonempty(text(target,"location")){return false;}
    array(value,"required_case_kinds").is_some_and(|items|!items.is_empty()&&items.iter().all(|item|item.text().is_ok_and(|kind|["positive","negative","malformed","cancellation","teardown"].contains(&kind))))&&["dependency_obligation_ids","residual_unknown_ids"].iter().all(|field|array(value,field).is_some_and(|items|items.iter().all(|item|item.text().is_ok_and(stable_id))))&&["unavailable_authority","required_next_evidence"].iter().all(|field|array(value,field).is_some_and(|items|items.iter().all(|item|item.text().is_ok_and(|text|!text.trim().is_empty()))))&&array(value,"review_evidence_ids").is_some_and(|items|!items.is_empty()&&items.iter().all(|item|item.text().is_ok_and(|id|is_prefixed_digest(id,"ev"))))
}

fn original_authority_satisfied(required:&str,evidence:&Json)->bool {
    if text(evidence,"confidence")!=Some("observed"){return false;}
    match required {
        "static"=>text(evidence,"authority")==Some("shipped-artifact"),
        "runtime"=>matches!(text(evidence,"authority"),Some("controlled-replay"|"external-service")),
        "external"=>text(evidence,"authority")==Some("external-service"),
        "process"=>text(evidence,"authority")==Some("controlled-replay")&&text(evidence,"operation")==Some("capture_process_scenario")&&text(evidence,"predicate_type")==Some("rea.process-capture")&&text(get(evidence,"provider"),"id")==Some("rea-process")&&text(get(evidence,"provider"),"version")==Some("3"),
        _=>false,
    }
}
fn proof_authority_satisfies(actual:&str,required:&str)->bool {
    match required {
        "unit"=>["unit","integration","protocol","renderer","packaged-process","native-abi","live-observation","external"].contains(&actual),
        "integration"=>["integration","protocol","renderer","packaged-process","native-abi","live-observation"].contains(&actual),
        "protocol"=>["protocol","packaged-process","live-observation"].contains(&actual),
        "renderer"=>["renderer","packaged-process","live-observation"].contains(&actual),
        "packaged-process"=>["packaged-process","live-observation"].contains(&actual),
        "native-abi"=>actual=="native-abi", "live-observation"=>actual=="live-observation", "external"=>actual=="external", _=>false,
    }
}
fn proof_authority_evidence_satisfies(authority:&str,actual:&str)->bool {
    match authority {
        "unit"=>["shipped-artifact","controlled-replay"].contains(&actual),
        "integration"=>actual=="controlled-replay",
        "protocol"|"renderer"|"live-observation"=>["controlled-replay","external-service"].contains(&actual),
        "packaged-process"=>actual=="controlled-replay", "native-abi"=>["shipped-artifact","controlled-replay"].contains(&actual),
        "external"=>actual=="external-service", _=>false,
    }
}
fn proof_outcomes(evidence:&Json,kind:&str,obligation_id:&str,version:u64,owner_sha:&str,claim:&Json)->std::result::Result<Vec<bool>,&'static str> {
    if text(evidence,"confidence")!=Some("observed"){return Err("unobserved-proof");}
    if text(evidence,"predicate_type")!=Some("rea.reconstruction-proof")||text(evidence,"operation")!=Some("verify_reconstruction_obligations"){return Err("unrecognized-proof");}
    let bindings=array(get(evidence,"normalized_result"),"bindings").filter(|items|!items.is_empty()).ok_or("invalid-proof")?;
    for binding in bindings {if !keys_are(binding,&["obligation_id","obligation_version","owner_sha256","fixtures","verifiers"])||!array(binding,"fixtures").is_some_and(|items|items.iter().all(|item|keys_are(item,&["fixture_id","case_kind","passed"])))||!array(binding,"verifiers").is_some_and(|items|items.iter().all(|item|keys_are(item,&["verifier_id","claim_id","passed"]))){return Err("invalid-proof");}}
    let matches=bindings.iter().filter(|item|text(item,"obligation_id")==Some(obligation_id)).collect::<Vec<_>>();if matches.is_empty(){return Err("obligation-mismatch");}
    let owners=matches.into_iter().filter(|item|text(item,"owner_sha256")==Some(owner_sha)).collect::<Vec<_>>();if owners.is_empty(){return Err("owner-mismatch");}
    let revisions=owners.into_iter().filter(|item|u64_value(get(item,"obligation_version"))==Some(version)).collect::<Vec<_>>();if revisions.is_empty(){return Err("revision-mismatch");}
    let outcomes=revisions.iter().flat_map(|binding|{let entries=if kind=="fixture"{array(binding,"fixtures").unwrap_or(&[])}else{array(binding,"verifiers").unwrap_or(&[])};entries.iter().filter(|entry|if kind=="fixture"{text(entry,"fixture_id")==text(claim,"fixture_id")&&text(entry,"case_kind")==text(claim,"case_kind")}else{text(entry,"verifier_id")==text(claim,"verifier_id")&&text(entry,"claim_id")==text(claim,"claim_id")}).filter_map(|entry|match get(entry,"passed"){Bool(value)=>Some(*value),_=>None}).collect::<Vec<_>>()}).collect::<Vec<_>>();
    if outcomes.is_empty(){Err("claim-mismatch")}else if outcomes.iter().all(|passed|*passed){Ok(outcomes)}else{Err("failed-proof")}
}

pub(super) fn build_ledger(args: &Json) -> Result<Json> {
    let input=LedgerInput { evidence_bundle:args.get("evidence_bundle")?, reviewed_obligations:arrays(args,"reviewed_obligations")?, manifest:args.get("manifest")? };
    for reviewed in input.reviewed_obligations { if !validate_reviewed_obligation(reviewed) { return Err("Provide valid reviewed obligations and a reconstruction manifest.".into()); } }
    let bundle=authenticate_bundle(input.evidence_bundle)?;
    let (bindings,contradictions)=validate_manifest(input.manifest)?;
    let records:BTreeMap<String,&Json>=bundle.records.iter().filter_map(|record|text(record,"evidence_id").map(|id|(id.to_owned(),record))).collect();
    let (candidates,generation_limitations)=derive_candidates(&bundle,&records,input.reviewed_obligations)?;
    let candidate_ids:BTreeSet<String>=candidates.iter().filter_map(|item|text(item,"obligation_id").map(str::to_owned)).collect();
    let orphan_ids:BTreeSet<String>=bindings.iter().chain(contradictions).filter_map(|item|text(item,"obligation_id").map(str::to_owned)).filter(|id|!candidate_ids.contains(id)).collect();
    let mut obligations=Vec::new();
    for candidate in &candidates {
        let id=text(candidate,"obligation_id").unwrap_or("");let matched:Vec<&Json>=bindings.iter().filter(|binding|text(binding,"obligation_id")==Some(id)).collect();let binding=if matched.len()==1{Some(matched[0])}else{None};let mut diagnostics=Vec::<Json>::new();
        let mut diag=|code:&str,detail:&str|diagnostics.push(obj(vec![("code",s(code)),("detail",s(detail))]));
        if u64_value(get(candidate,"definitionCount")).unwrap_or(1)>1{diag("duplicate-definition","Multiple candidate definitions share this obligation ID.");}
        if matched.is_empty(){diag("missing-owner","No reconstruction manifest binding owns this obligation.");}else if matched.len()>1{diag("ambiguous-owner","Multiple reconstruction manifest bindings claim this obligation.");}
        let mut observed_by_key=BTreeMap::<String,Json>::new();
        for case in array(candidate,"observed_cases").unwrap_or(&[]) { let key=format!("{}:{}:{}",text(case,"kind").unwrap_or(""),text(case,"evidence_id").unwrap_or(""),text(case,"location").unwrap_or("")); observed_by_key.insert(key,case.clone()); }
        if let Some(binding)=binding {
            if matches!(get(candidate,"requires_parser_type"),Bool(true))&&get(binding,"parser_type")==&Null{diag("missing-parser-type","This boundary requires an explicit parser, schema, and domain type.");}
            for case in arrays(binding,"original_cases")?{let key=format!("{}:{}:{}",text(case,"kind").unwrap_or(""),text(case,"evidence_id").unwrap_or(""),text(case,"location").unwrap_or(""));observed_by_key.insert(key,case.clone());}
            for fixture in arrays(binding,"fixtures")? {for evidence_id in text_vec(fixture,"evidence_ids"){if !records.contains_key(&evidence_id){diag("missing-case",&format!("{} fixture {} references Evidence {evidence_id}, which is absent from the bundle.",text(fixture,"case_kind").unwrap_or(""),text(fixture,"fixture_id").unwrap_or("")));}}}
            for case_kind in text_vec(candidate,"required_case_kinds"){
                let fixtures=arrays(binding,"fixtures")?.iter().filter(|fixture|text(fixture,"case_kind")==Some(case_kind.as_str())).collect::<Vec<_>>();
                if fixtures.is_empty(){diag("missing-case",&format!("Required {case_kind} fixture is missing."));}
                let required=text(candidate,"required_fixture_authority").unwrap_or("");let mut failures=BTreeSet::<String>::new();let mut authority_ok=true;let mut proof_ok=true;
                for fixture in fixtures {
                    let fixture_authority=text(fixture,"authority").unwrap_or("");if !proof_authority_satisfies(fixture_authority,required){authority_ok=false;failures.insert("insufficient-authority".into());}
                    for evidence_id in text_vec(fixture,"evidence_ids") {
                        let outcome=records.get(&evidence_id).map(|record|if proof_authority_evidence_satisfies(fixture_authority,text(record,"authority").unwrap_or("")){proof_outcomes(record,"fixture",id,u64_value(get(candidate,"obligation_version")).unwrap_or(1),text(get(binding,"owner"),"owner_sha256").unwrap_or(""),fixture)}else{Err("insufficient-authority")}).unwrap_or(Err("missing-evidence"));
                        if let Err(reason)=outcome{proof_ok=false;failures.insert(reason.to_owned());}
                    }
                }
                if !authority_ok||failures.contains("insufficient-authority"){diag("weak-fixture-authority",&format!("{case_kind} fixture lacks {required} authority."));}
                if !proof_ok{diag(if failures.contains("failed-proof"){"fixture-failed"}else{"inapplicable-fixture-proof"},&format!("{case_kind} fixture proof qualification: {}.",failures.into_iter().collect::<Vec<_>>().join(", ")));}
            }
            match get(binding,"verifier") {Null=>diag("missing-verifier","No verifier claim is bound to this obligation."),verifier=>{
                if !text_vec(verifier,"enumerated_obligation_ids").iter().any(|item|item==id){diag("verifier-does-not-enumerate","The verifier claim does not enumerate this obligation ID.");}
                let result_id=text(verifier,"result_evidence_id").unwrap_or("");let result=records.get(result_id).copied();if result.is_none(){diag("missing-verifier-result","The latest verifier result Evidence is absent from the bundle.");}
                let verifier_authority=text(verifier,"authority").unwrap_or("");let required=text(candidate,"required_verifier_authority").unwrap_or("");
                if !proof_authority_satisfies(verifier_authority,required){diag("weak-verifier-authority",&format!("Verifier authority does not satisfy {required}."));}
                if let Some(record)=result {
                    if proof_authority_evidence_satisfies(verifier_authority,text(record,"authority").unwrap_or("")) {
                        if let Err(reason)=proof_outcomes(record,"verifier",id,u64_value(get(candidate,"obligation_version")).unwrap_or(1),text(get(binding,"owner"),"owner_sha256").unwrap_or(""),verifier){
                            let code=match reason{"failed-proof"=>"verifier-failed","insufficient-authority"=>"weak-verifier-authority",_=>"inapplicable-verifier-proof"};diag(code,&format!("Verifier proof qualification: {reason}."));
                        }
                    } else {diag("weak-verifier-authority",&format!("Verifier authority does not satisfy {required}."));}
                }
                match text(verifier,"status"){Some("pass")=>{},Some("fail")=>diag("verifier-failed","Latest verifier status is fail."),Some(status)=>diag("verifier-unavailable",&format!("Latest verifier status is {status}.")),None=>diag("verifier-unavailable","Latest verifier status is unknown.")}
            }}
        }
        let observed_cases=observed_by_key.into_values().collect::<Vec<_>>();
        let authority=text(candidate,"required_original_authority").unwrap_or("static");let qualifies=array(candidate,"authority_references").unwrap_or(&[]).iter().any(|reference|records.get(text(reference,"evidence_id").unwrap_or("")).is_some_and(|record|(authority!="static"||matches!(text(reference,"state"),Some("candidate"|"observed")))&&original_authority_satisfied(authority,record)))||observed_cases.iter().any(|case|records.get(text(case,"evidence_id").unwrap_or("")).is_some_and(|record|original_authority_satisfied(authority,record)));
        if !qualifies{diag("static-only",&format!("No {authority} authority characterizes the original finite behavior."));}
        match text(candidate,"disposition"){Some("blocked")=>diag("blocked","Reviewed disposition marks this obligation blocked."),Some("out-of-scope")=>diag("out-of-scope","Reviewed disposition marks this obligation out of scope; it remains visible."),_=>{}}
        for contradiction in contradictions.iter().filter(|item|text(item,"obligation_id")==Some(id)){let ids=text_vec(contradiction,"evidence_ids");let missing=ids.iter().filter(|evidence_id|!records.contains_key(*evidence_id)).cloned().collect::<Vec<_>>();if !missing.is_empty(){diag("contradiction-evidence-missing",&format!("Contradiction references missing Evidence: {}.",missing.join(", ")));}if ids.iter().all(|evidence_id|records.contains_key(evidence_id)){diag("contradiction","Authenticated contradictory Evidence reopens this obligation.");}}
        for unknown_id in text_vec(candidate,"residual_unknown_ids"){diag("residual-unknown",&format!("Residual unknown remains visible: {unknown_id}."));}
        for unavailable in text_vec(candidate,"unavailable_authority"){diag("unavailable-authority",&unavailable);}
        for case in &observed_cases {let evidence_id=text(case,"evidence_id").unwrap_or("");if !records.contains_key(evidence_id){diag("missing-original-case",&format!("Original {} case references Evidence {evidence_id}, which is absent from the bundle.",text(case,"kind").unwrap_or("")));}}
        for case_kind in text_vec(candidate,"required_case_kinds") {
            let cases=observed_cases.iter().filter(|case|text(case,"kind")==Some(case_kind.as_str())).collect::<Vec<_>>();
            if cases.is_empty(){diag("missing-original-case",&format!("Original {case_kind} behavior has not been observed."));}
            else if !cases.iter().any(|case|records.get(text(case,"evidence_id").unwrap_or("")).is_some_and(|record|original_authority_satisfied(authority,record))){diag("weak-original-case-authority",&format!("Original {case_kind} behavior lacks {authority} Evidence."));}
        }
        diagnostics.sort_by(|a,b|format!("{}:{}",text(a,"code").unwrap_or(""),text(a,"detail").unwrap_or("")).cmp(&format!("{}:{}",text(b,"code").unwrap_or(""),text(b,"detail").unwrap_or(""))));diagnostics.dedup_by(|a,b|canonical_json(a)==canonical_json(b));
        let status=if diagnostics.iter().any(|item|text(item,"code")==Some("out-of-scope")){"out-of-scope"}else if diagnostics.iter().any(|item|text(item,"code")==Some("blocked")){"blocked"}else if diagnostics.iter().any(|item|text(item,"code")==Some("contradiction")){"contradicted"}else if diagnostics.iter().any(|item|["duplicate-definition","residual-unknown","unavailable-authority"].contains(&text(item,"code").unwrap_or(""))){"unknown"}else if binding.is_none(){"unowned"}else if diagnostics.is_empty(){"verified"}else{"implemented"};
        let mut out=BTreeMap::new();for (key,value) in match candidate {Obj(fields)=>fields,_=>unreachable!()}{if !["definitionCount","disposition"].contains(&key.as_str()){out.insert(key.clone(),value.clone());}}
        out.insert("observed_cases".into(),Arr(observed_cases));out.insert("binding".into(),binding.map(|value|value.clone()).unwrap_or(Null));out.insert("status".into(),s(status));out.insert("diagnostics".into(),Arr(diagnostics));obligations.push(Obj(out.into()));
    }
    for _ in 0..obligations.len() {
        let statuses:BTreeMap<String,String>=obligations.iter().filter_map(|item|Some((text(item,"obligation_id")?.to_owned(),text(item,"status")?.to_owned()))).collect();let mut changed=false;
        for obligation in &mut obligations {
            let mut diagnostics=array(obligation,"diagnostics").unwrap_or(&[]).to_vec();
            for dependency in text_vec(obligation,"dependency_obligation_ids") {let missing=!candidate_ids.contains(&dependency);let status=statuses.get(&dependency).map(String::as_str);if missing||status!=Some("verified"){diagnostics.push(obj(vec![("code",s(if missing{"dependency-missing"}else{"dependency-open"})),("detail",s(&format!("Dependency obligation is {}: {dependency}.",if missing{"missing"}else{"not verified"})))]));}}
            diagnostics.sort_by(|a,b|format!("{}:{}",text(a,"code").unwrap_or(""),text(a,"detail").unwrap_or("")).cmp(&format!("{}:{}",text(b,"code").unwrap_or(""),text(b,"detail").unwrap_or(""))));diagnostics.dedup_by(|a,b|canonical_json(a)==canonical_json(b));
            let old=text(obligation,"status").unwrap_or("unknown").to_owned();let has_dependency=diagnostics.iter().any(|item|matches!(text(item,"code"),Some("dependency-missing"|"dependency-open")));let next=if has_dependency&&!matches!(old.as_str(),"contradicted"|"out-of-scope"){"blocked".to_owned()}else{old.clone()};
            if let Obj(fields)=obligation {fields.insert("diagnostics".into(),Arr(diagnostics));if next!=old{fields.insert("status".into(),s(&next));changed=true;}}
        }
        if !changed{break;}
    }
    let mut limitations=generation_limitations;if candidates.is_empty(){limitations.push("No reconstruction obligations were derived; closure cannot be claimed.".into());}if !orphan_ids.is_empty(){limitations.push(format!("Manifest entries reference unknown obligations: {}.",orphan_ids.iter().cloned().collect::<Vec<_>>().join(", ")));}
    let mut links=BTreeSet::<String>::new();for obligation in &obligations{links.extend(text_vec(obligation,"authority_references").into_iter());for reference in arrays(obligation,"authority_references")?{if let Some(id)=text(reference,"evidence_id"){links.insert(id.to_owned());}}for case in arrays(obligation,"observed_cases")?{if let Some(id)=text(case,"evidence_id"){links.insert(id.to_owned());}}if let Some(binding)=match get(obligation,"binding"){Null=>None,value=>Some(value)}{for case in arrays(binding,"original_cases")?{if let Some(id)=text(case,"evidence_id"){links.insert(id.to_owned());}}for fixture in arrays(binding,"fixtures")?{links.extend(text_vec(fixture,"evidence_ids"));}if let Some(id)=text(get(binding,"verifier"),"result_evidence_id"){links.insert(id.to_owned());}}}for entry in bindings.iter().chain(contradictions){links.extend(text_vec(entry,"evidence_ids"));if let Some(verifier)=match get(entry,"verifier"){Null=>None,value=>Some(value)}{if let Some(id)=text(verifier,"result_evidence_id"){links.insert(id.to_owned());}for fixture in arrays(entry,"fixtures").unwrap_or(&[]){links.extend(text_vec(fixture,"evidence_ids"));}for case in arrays(entry,"original_cases").unwrap_or(&[]){if let Some(id)=text(case,"evidence_id"){links.insert(id.to_owned());}}}}
    let missing=links.iter().filter(|id|!records.contains_key(*id)).count();if missing>0{limitations.push(format!("The ledger retains {missing} Evidence reference(s) absent from the input bundle; closure cannot be claimed."));}limitations.sort();limitations.dedup();
    let summary=ledger_summary(&obligations);let reports=ledger_reports(&obligations);let ownership=ledger_ownership(&obligations);let dependencies=ledger_dependencies(&obligations);let link_json=str_array(links.iter().cloned());
    let required_open:Vec<&Json>=obligations.iter().filter(|item|matches!(get(item,"required"),Bool(true))&&text(item,"status")!=Some("verified")).collect();
    let failed=required_open.iter().any(|item|text(item,"status")==Some("contradicted")||arrays(item,"diagnostics").unwrap_or(&[]).iter().any(|diagnostic|["verifier-failed","fixture-failed"].contains(&text(diagnostic,"code").unwrap_or(""))));
    let status=if obligations.is_empty(){"unknown"}else if failed{"failed"}else if !limitations.is_empty()||required_open.iter().any(|item|text(item,"status")==Some("unknown")){"unknown"}else if required_open.is_empty(){"ready"}else{"open"};
    let coverage=obj(vec![("status",s(if limitations.is_empty(){"complete"}else{"partial"}))]);
    let semantic=obj(vec![("coverage",coverage.clone()),("summary",summary.clone()),("reports",reports.clone()),("ownership_graph",ownership.clone()),("dependency_graph",dependencies.clone()),("obligations",Arr(obligations.clone())),("evidence_links",link_json.clone()),("limitations",str_array(limitations.clone()))]);
    let closure=digest_json(&obj(vec![("schema",s("ReconstructionObligationClosure")),("status",s(status)),("coverage",coverage),("summary",summary),("reports",reports),("ownership_graph",ownership),("dependency_graph",dependencies),("obligations",Arr(obligations)),("evidence_links",link_json),("limitations",str_array(limitations.clone()))]))?;
    let evidence_ids:Vec<String>=bundle.records.iter().filter_map(|record|text(record,"evidence_id").map(str::to_owned)).collect();let obligation_ids:Vec<String>=candidates.iter().filter_map(|candidate|text(candidate,"obligation_id").map(str::to_owned)).collect();
    let ledger_id=format!("rol_{}",digest_json(&obj(vec![("schema",s("ReconstructionObligationLedger")),("evidence_ids",str_array(evidence_ids)),("obligation_ids",str_array(obligation_ids)),("closure_digest",s(&closure))]))?);
    // The ledger is serialized through its declared output shape, carrying the
    // same fields the bundle has always answered with.
    let shape=ObligationLedgerOutputShape {
        schema:"ReconstructionObligationLedger".to_owned(),
        ledger_id:ledger_id.clone(),
        closure_digest:closure.clone(),
        status:status.to_owned(),
        coverage:get(&semantic,"coverage").clone(),
        summary:get(&semantic,"summary").clone(),
        reports:get(&semantic,"reports").clone(),
        ownership_graph:match get(&semantic,"ownership_graph") { Arr(items)=>items.clone(), _=>Vec::new() },
        dependency_graph:match get(&semantic,"dependency_graph") { Arr(items)=>items.clone(), _=>Vec::new() },
        obligations:match get(&semantic,"obligations") { Arr(items)=>items.clone(), _=>Vec::new() },
        evidence_links:text_vec(&semantic,"evidence_links"),
        limitations:text_vec(&semantic,"limitations"),
    };
    let ledger=obj(vec![
        ("coverage",shape.coverage),
        ("summary",shape.summary),
        ("reports",shape.reports),
        ("ownership_graph",Arr(shape.ownership_graph)),
        ("dependency_graph",Arr(shape.dependency_graph)),
        ("obligations",Arr(shape.obligations)),
        ("evidence_links",str_array(shape.evidence_links)),
        ("limitations",str_array(shape.limitations)),
        ("schema",s(&shape.schema)),
        ("ledger_id",s(&shape.ledger_id)),
        ("closure_digest",s(&shape.closure_digest)),
        ("status",s(&shape.status)),
    ]);
    let mut evidence=obj(vec![
        ("evidence_id",s("ev_0000000000000000000000000000000000000000000000000000000000000000")),
        ("evidence_format",Num("2".into())),
        ("subject",obj(vec![("identity",obj(vec![("kind",s("unknown")),("reason",s("derived-from-linked-evidence"))])),("name",Null),("local_path",Null)])),
        ("provider",obj(vec![("id",s("rea-javascript-application-workflows")),("name",s("REA JavaScript application workflows")),("version",s("1"))])),
        ("analysis_profile",Null),
        ("predicate_type",s("rea.reconstruction-obligation-ledger")),
        ("operation",s("build_reconstruction_obligation_ledger")),
        ("parameters",obj(vec![("ledger_id",s(&ledger_id)),("closure_digest",s(&closure))])),
        ("raw_result",Null),
        ("normalized_result",ledger.clone()),
        ("confidence",s("inferred")),
        ("authority",s("analyst-inference")),
        ("environment",Null),
        ("limitations",get(&ledger,"limitations").clone()),
        ("relationship_coverage",Null),
        ("locations",Arr(Vec::new())),
        ("evidence_links",get(&ledger,"evidence_links").clone()),
    ]);
    let id=super::evidence_id(&evidence);
    if let Obj(fields)=&mut evidence { fields.insert("evidence_id".into(),s(&id)); }
    super::validate_record(&evidence)?;
    Ok(evidence)
}

fn ledger_summary(obligations:&[Json])->Json{
    let count=|keys:&[&str],get_key:fn(&Json)->Option<&str>|->Json{Arr(keys.iter().map(|key|obj(vec![("key",s(key)),("count",num(obligations.iter().filter(|item|get_key(item)==Some(key)).count()))])).collect())};
    let by_authority=Arr(EVIDENCE_AUTHORITIES.iter().map(|key|obj(vec![("key",s(key)),("count",num(obligations.iter().filter(|item|array(item,"authority_references").is_some()&&arrays(item,"authority_references").unwrap_or(&[]).iter().any(|reference|text(reference,"authority")==Some(key))).count()))])).collect());
    obj(vec![("total",num(obligations.len())),("required",num(obligations.iter().filter(|item|matches!(get(item,"required"),Bool(true))).count())),("verified",num(obligations.iter().filter(|item|text(item,"status")==Some("verified")).count())),("required_open",num(obligations.iter().filter(|item|matches!(get(item,"required"),Bool(true))&&text(item,"status")!=Some("verified")).count())),("by_status",count(LEDGER_STATUSES,|item|text(item,"status"))),("by_application_layer",count(LEDGER_LAYERS,|item|text(item,"application_layer"))),("by_evidence_authority",by_authority),("by_source_state",count(LEDGER_STATES,|item|text(item,"source_state")))])
}
fn ledger_reports(obligations:&[Json])->Json{
    let with=|code:&str|->Json{let mut ids=obligations.iter().filter(|item|arrays(item,"diagnostics").unwrap_or(&[]).iter().any(|diagnostic|text(diagnostic,"code")==Some(code))).filter_map(|item|text(item,"obligation_id").map(str::to_owned)).collect::<Vec<_>>();ids.sort();str_array(ids)};
    let mut unknowns=obligations.iter().flat_map(|item|text_vec(item,"residual_unknown_ids")).collect::<Vec<_>>();unknowns.sort();unknowns.dedup();
    obj(vec![("missing_owner_obligation_ids",with("missing-owner")),("missing_verifier_obligation_ids",with("missing-verifier")),("contradicted_obligation_ids",with("contradiction")),("residual_unknown_ids",str_array(unknowns))])
}
fn ledger_ownership(obligations:&[Json])->Json{let mut rows=Vec::new();for item in obligations{let binding=get(item,"binding");if binding==&Null{continue;}rows.push(obj(vec![("obligation_id",get(item,"obligation_id").clone()),("module_path",get(get(binding,"owner"),"module_path").clone()),("symbol",get(get(binding,"owner"),"symbol").clone())]));}rows.sort_by_key(canonical_json);Arr(rows)}
fn ledger_dependencies(obligations:&[Json])->Json{let mut rows=Vec::new();for item in obligations{for id in text_vec(item,"dependency_obligation_ids"){rows.push(obj(vec![("obligation_id",get(item,"obligation_id").clone()),("depends_on_obligation_id",s(&id))]));}}rows.sort_by_key(canonical_json);Arr(rows)}

fn verify_reconstruction(args: &Json) -> Result<Json> {
    let raw_spec = args.get("specification")?;
    if matches!(raw_spec, Obj(_)) && !has(raw_spec, "name") && !has(raw_spec, "claims") {
        return Err(super::admission::schema_rejected(
            "verify_reconstruction",
            "The arguments for MCP tool verify_reconstruction do not match its advertised input schema.",
            vec![
                super::admission::issue(
                    super::admission::text_path(&["specification", "name"]),
                    "missing_argument",
                    Some("Invalid input: expected string, received undefined"),
                    Some(s("string")),
                    None,
                ),
                super::admission::issue(
                    super::admission::text_path(&["specification", "claims"]),
                    "missing_argument",
                    Some("Invalid input: expected array, received undefined"),
                    Some(s("array")),
                    None,
                ),
            ],
        ));
    }
    let specification = normalize_reconstruction_spec(raw_spec)?;
    let bundle = current_bundle()?;
    let records: BTreeMap<String, &Json> = bundle.records.iter().filter_map(|record| text(record, "evidence_id").map(|id| (id.to_owned(), record))).collect();
    let heads = reconstruction_unknown_heads(&bundle.unknowns);
    let mut results = Vec::new();
    let mut visual_selectors = BTreeSet::new();
    for (index, claim) in arrays(&specification, "claims")?.iter().enumerate() {
        let result = evaluate_reconstruction_claim(claim, index, &records, &heads)?;
        if text(claim, "kind") == Some("visual") {
            let key = format!("visual\0{}\0{}\0{}\0{}", text(claim, "comparison_evidence_id").unwrap_or(""),
                text(claim, "dimension").unwrap_or(""), text_vec(&result, "left_evidence_ids").first().map(String::as_str).unwrap_or(""),
                text_vec(&result, "right_evidence_ids").first().map(String::as_str).unwrap_or(""));
            if !visual_selectors.insert(key) { return Err("Claim comparison selectors must be unique".into()); }
        }
        results.push(result);
    }
    results.sort_by_key(|item| text(item, "claim_id").unwrap_or("").to_owned());
    let failed = results.iter().filter(|item| text(item, "status") == Some("fail")).count();
    let unresolved = results.iter().filter(|item| text(item, "status") == Some("unknown")).count();
    let status = if failed > 0 { "fail" } else if unresolved > 0 { "unknown" } else { "pass" };
    let direct_evidence_links = unique_strings(results.iter().flat_map(|item| text_vec(item, "evidence_links")));
    let probes = reconstruction_probe_output(&results, &heads);
    let mut digest_spec = specification.clone();
    if let Obj(fields) = &mut digest_spec { if let Some(Arr(claims)) = fields.get_mut("claims") { claims.sort_by_key(|claim| text(claim, "claim_id").unwrap_or("").to_owned()); } }
    let spec_sha = super::digest_json(&digest_spec)?;
    let kind_count = |kinds: &[&str]| results.iter().filter(|item| kinds.contains(&text(item, "kind").unwrap_or(""))).count();
    let verification = obj(vec![
        ("status", s(status)), ("specification_sha256", s(&spec_sha)),
        ("summary", obj(vec![
            ("total", num(results.len())), ("passed", num(results.iter().filter(|item| text(item, "status") == Some("pass")).count())),
            ("failed", num(failed)), ("unknown", num(unresolved)),
            ("behavioral", num(kind_count(&["behavioral"]))),
            ("structural", num(kind_count(&["structural-function", "structural-artifact"]))),
            ("visual", num(kind_count(&["visual"]))),
        ])),
        ("claims", obj(vec![("items", Arr(results.clone()))])),
        ("recommended_probes", Arr(probes.clone())), ("evidence_links", str_array(direct_evidence_links.clone())),
        ("limitations", str_array(vec!["Pass means every declared claim passed; it does not establish global implementation equivalence.".into()])),
    ]);
    let closure_ids = evidence_closure(&direct_evidence_links, &records)?;
    let evidence_links = str_array(closure_ids.clone());
    let claim_ids = arrays(&specification, "claims")?.iter().filter_map(|claim| text(claim, "claim_id").map(str::to_owned)).collect::<Vec<_>>();
    let provider = obj(vec![("id", s("rea-reconstruction-verifier")), ("name", s("REA reconstruction verifier")), ("version", s("1"))]);
    let profile_parameters = obj(vec![("workflow_revision", Num("2".into()))]);
    let profile_digest = super::digest_json(&obj(vec![("provider", provider.clone()), ("parameters", profile_parameters.clone())]))?;
    let mut evidence = obj(vec![
        ("evidence_id", s("ev_0000000000000000000000000000000000000000000000000000000000000000")),
        ("evidence_format", Num("2".into())),
        ("subject", obj(vec![("identity", obj(vec![("kind", s("unknown")), ("reason", s("derived-from-linked-evidence"))])), ("name", Null), ("local_path", Null)])),
        ("provider", provider.clone()),
        ("analysis_profile", obj(vec![("provider", provider), ("parameters", profile_parameters), ("digest", s(&profile_digest))])),
        ("predicate_type", s("rea.reconstruction-verification")), ("operation", s("verify_reconstruction")),
        ("parameters", obj(vec![("specification_sha256", s(&spec_sha)), ("claim_ids", str_array(claim_ids))])),
        ("raw_result", Null), ("normalized_result", verification.clone()), ("confidence", s("derived")),
        ("authority", s("analyst-inference")), ("environment", Null), ("limitations", get(&verification, "limitations").clone()),
        ("relationship_coverage", Null), ("locations", Arr(Vec::new())), ("evidence_links", evidence_links.clone()),
    ]);
    let evidence_id = super::evidence_id(&evidence);
    if let Obj(fields) = &mut evidence { fields.insert("evidence_id".into(), s(&evidence_id)); }
    super::validate_record(&evidence)?;
    let mut sources = Vec::new();
    for id in closure_ids {
        let source = records.get(&id).ok_or_else(|| format!("Missing evidence from reconstruction verification closure: {id}"))?;
        sources.push((*source).clone());
    }
    let unresolved_unknown = if status == "unknown" {
        Some(obj(vec![
            ("question", s(&format!("Does the reconstruction satisfy every declared claim? (Evidence {evidence_id})"))),
            ("severity", s("high")), ("domain", s("reconstruction-verification")),
            ("supporting_evidence_ids", str_array(vec![evidence_id.clone()])), ("contradicting_evidence_ids", Arr(Vec::new())),
            ("required_authority", Null), ("required_confidence", s("derived")), ("required_environment", Null),
            ("recommended_probes", probe_unknown_inputs(&probes)), ("relationships", Arr(Vec::new())),
        ]))
    } else { None };
    let mut retained_sources = sources.clone();
    retained_sources.push(evidence.clone());
    super::retain_session_evidence(retained_sources, Vec::new())?;
    // The unknown question is recorded by the original workflow only when status is unknown.
    // This fixture returns the evidence record itself; the question stays constructed so the branch remains live.
    let _recorded_unknown = unresolved_unknown;
    Ok(evidence)
}

fn normalize_reconstruction_spec(input: &Json) -> Result<Json> {
    let name = text(input, "name").ok_or("specification.name is required")?.trim();
    if name.is_empty() { return Err("specification.name must be nonempty".into()); }
    let raw_claims = arrays(input, "claims")?;
    if raw_claims.is_empty() { return Err("specification.claims must contain at least one claim".into()); }
    let mut claims = Vec::new();
    let mut claim_ids = BTreeSet::new();
    let mut selectors = BTreeSet::new();
    for (index, raw) in raw_claims.iter().enumerate() {
        let claim_id = text(raw, "claim_id").filter(|value| stable_id(value)).ok_or_else(|| format!("claims[{index}].claim_id is invalid"))?;
        if !claim_ids.insert(claim_id.to_owned()) { return Err("Claim IDs must be unique".into()); }
        let title = text(raw, "title").map(str::trim).filter(|value| !value.is_empty()).ok_or_else(|| format!("claims[{index}].title is required"))?;
        let comparison_id = text(raw, "comparison_evidence_id").filter(|id| is_prefixed_digest(id, "ev")).ok_or_else(|| format!("claims[{index}].comparison_evidence_id is invalid"))?;
        let kind = text(raw, "kind").ok_or_else(|| format!("claims[{index}].kind is required"))?;
        let dimension = text(raw, "dimension").filter(|value| !value.is_empty()).ok_or_else(|| format!("claims[{index}].dimension is required"))?;
        let kind_ok = match kind {
            "behavioral" => ["overall", "terminal", "interaction", "exit", "filesystem", "process"].contains(&dimension),
            "structural-function" => ["overall", "identity", "pseudocode", "assembly", "comments", "calls", "references", "strings_names", "cfg", "similarity"].contains(&dimension),
            "structural-artifact" | "visual" => dimension == "overall",
            _ => false,
        };
        if !kind_ok { return Err(format!("claims[{index}] has an unsupported kind or dimension")); }
        let mut claim = obj(vec![("claim_id", s(claim_id)), ("title", s(title)), ("comparison_evidence_id", s(comparison_id)), ("kind", s(kind)), ("dimension", s(dimension))]);
        if kind == "visual" {
            if get(raw, "source_evidence") != &Null {
                let selector = get(raw, "source_evidence");
                let before = text(selector, "before_evidence_id").filter(|id| is_prefixed_digest(id, "ev")).ok_or("Visual source_evidence.before_evidence_id is invalid")?;
                let after = text(selector, "after_evidence_id").filter(|id| is_prefixed_digest(id, "ev")).ok_or("Visual source_evidence.after_evidence_id is invalid")?;
                if let Obj(fields) = &mut claim { fields.insert("source_evidence".into(), obj(vec![("before_evidence_id", s(before)), ("after_evidence_id", s(after))])); }
            }
        }
        let key = format!("{kind}\0{comparison_id}\0{dimension}\0{}", if kind == "visual" { get(&claim, "source_evidence").string() } else { String::new() });
        if !selectors.insert(key) { return Err("Claim comparison selectors must be unique".into()); }
        claims.push(claim);
    }
    Ok(obj(vec![("name", s(name)), ("claims", Arr(claims))]))
}

fn evaluate_reconstruction_claim(claim: &Json, _index: usize, records: &BTreeMap<String, &Json>, heads: &BTreeMap<String, &Json>) -> Result<Json> {
    let id = text(claim, "comparison_evidence_id").unwrap_or("");
    let comparison = records.get(id).ok_or_else(|| format!("Missing comparison Evidence {id}"))?;
    let kind = text(claim, "kind").unwrap_or("");
    let expected_op = match kind { "behavioral" => "compare_process_captures", "structural-function" => "compare_functions", "structural-artifact" => "compare_artifacts", "visual" => "compare_web_screenshots", _ => return Err("Unsupported reconstruction claim kind".into()) };
    if text(comparison, "operation") != Some(expected_op) { return Err(format!("Claim {} requires {expected_op} Evidence; selected {}", text(claim, "claim_id").unwrap_or(""), text(comparison, "operation").unwrap_or("unknown"))); }
    validate_comparison_identity(comparison)?;
    if kind != "visual" { validate_comparison_evidence(comparison, expected_op)?; }
    let (sides, observation, selected_dimensions, independent_function_change) = comparison_observation(claim, comparison, records)?;
    let all_source_ids = unique_strings(sides.0.iter().chain(sides.1.iter()).cloned());
    if kind != "visual" && !same_string_set(&text_vec(comparison, "evidence_links"), &all_source_ids) { return Err("Comparison Evidence closure disagrees with its parameters".into()); }
    if kind == "visual" && !text_vec(comparison, "evidence_links").is_empty() && !same_string_set(&text_vec(comparison, "evidence_links"), &all_source_ids) { return Err("Screenshot comparison Evidence links disagree with its artifact inputs".into()); }
    let sources = all_source_ids.iter().map(|source_id| records.get(source_id).copied().ok_or_else(|| format!("Missing source Evidence {source_id}"))).collect::<Result<Vec<_>>>()?;
    validate_source_types(kind, &sources)?;
    let mut blockers = authority_limitations(kind, &sources, &sides);
    let mut diagnostics = Vec::new();
    if kind == "structural-function" && (text(claim, "dimension") == Some("calls") || (text(claim, "dimension") == Some("overall") && !independent_function_change)) {
        for source in &sources {
            let (source_blockers, source_diagnostics) = function_call_coverage(source);
            blockers.extend(source_blockers.into_iter().map(|reason| format!("Source {}: {reason}", text(source, "evidence_id").unwrap_or(""))));
            diagnostics.extend(source_diagnostics.into_iter().map(|reason| format!("Source {}: {reason}", text(source, "evidence_id").unwrap_or(""))));
        }
    }
    blockers.extend(process_source_coverage(kind, text(claim, "dimension").unwrap_or("overall"), &sources, &observation.0));
    if kind == "structural-artifact" {
        blockers.extend(artifact_source_replay(&sides, records, comparison, &observation.0)?);
    }
    if kind == "visual" {
        blockers.extend(screenshot_source_replay(&sides, records, comparison)?);
    }
    let unknowns = relevant_reconstruction_unknowns(heads, id, &all_source_ids, &selected_dimensions);
    let observed = observation.0;
    let claim_status = if !blockers.is_empty() { "unknown" }
        else if ["changed", "added", "removed", "contradiction"].contains(&observed.as_str()) { "fail" }
        else if ["unknown", "truncated"].contains(&observed.as_str()) || !unknowns.is_empty() { "unknown" }
        else { "pass" };
    let mut limitations = text_vec(comparison, "limitations");
    limitations.extend(observation.1);
    limitations.extend(blockers);
    limitations.extend(diagnostics);
    limitations.extend(unknowns.iter().filter_map(|unknown| text(unknown, "question").map(|question| format!("Residual unknown: {question}"))));
    let mut links = vec![id.to_owned()];
    links.extend(all_source_ids.clone());
    let left_ids = unique_strings(sides.0);
    let right_ids = unique_strings(sides.1);
    Ok(obj(vec![
        ("claim_id", get(claim, "claim_id").clone()), ("kind", get(claim, "kind").clone()), ("dimension", get(claim, "dimension").clone()),
        ("status", s(claim_status)), ("observed_status", s(&observed)), ("comparison_evidence_id", s(id)),
        ("left_evidence_ids", str_array(left_ids)), ("right_evidence_ids", str_array(right_ids)),
        ("evidence_links", str_array(unique_strings(links))),
        ("unknown_ids", str_array(unknowns.iter().filter_map(|unknown| text(unknown, "unknown_id").map(str::to_owned)).collect::<Vec<_>>())),
        ("limitations", str_array(unique_strings(limitations))),
    ]))
}

fn validate_comparison_identity(evidence: &Json) -> Result<()> {
    let operation = text(evidence, "operation").unwrap_or("");
    let (predicate, provider_id, provider_name, provider_version) = match operation {
        "compare_artifacts" => ("rea.artifact-comparison", "rea-artifact-comparison", "REA artifact comparison", "1"),
        "compare_functions" => ("rea.function-comparison", "rea-function-comparison", "REA function comparison", "1"),
        "compare_process_captures" => ("rea.process-comparison", "rea-process", "REA process capture", "3"),
        "compare_web_screenshots" => ("rea.web-screenshot-diff", "rea-cdp-browser", "REA Chrome DevTools Protocol observation provider", "2"),
        _ => return Err("Comparison Evidence identity or authority disagrees".into()),
    };
    let identity = get(get(evidence, "subject"), "identity");
    if text(evidence, "predicate_type") != Some(predicate)
        || text(get(evidence, "provider"), "id") != Some(provider_id)
        || (if operation == "compare_process_captures" {
            !matches!(text(get(evidence, "provider"), "name"), Some("REA process capture" | "REA deterministic process harness"))
        } else { text(get(evidence, "provider"), "name") != Some(provider_name) })
        || text(get(evidence, "provider"), "version") != Some(provider_version)
        || text(evidence, "confidence") != Some("derived")
        || text(evidence, "authority") != Some("analyst-inference")
        || text(identity, "kind") != Some("unknown")
        || text(identity, "reason") != Some("derived-from-linked-evidence")
    { return Err("Comparison Evidence identity or authority disagrees".into()); }
    Ok(())
}

fn comparison_observation(claim: &Json, evidence: &Json, records: &BTreeMap<String, &Json>) -> Result<((Vec<String>, Vec<String>), (String, Vec<String>), Vec<String>, bool)> {
    let operation = text(evidence, "operation").unwrap_or("");
    let kind = text(claim, "kind").unwrap_or("");
    let dimension = text(claim, "dimension").unwrap_or("overall");
    let result = get(evidence, "normalized_result");
    let mut selected_dimensions = vec![dimension.to_owned()];
    let mut independent_function_change = false;
    let mut observation_limitations = Vec::new();
    let (sides, observed) = if operation == "compare_web_screenshots" {
        let parameters = get(evidence, "parameters");
        let before_sha = text(parameters, "before_artifact_sha256").ok_or("Screenshot comparison is missing its before artifact digest")?;
        let after_sha = text(parameters, "after_artifact_sha256").ok_or("Screenshot comparison is missing its after artifact digest")?;
        let selected = get(claim, "source_evidence");
        let before = select_screenshot_source(records, before_sha, text(selected, "before_evidence_id"))?;
        let after = select_screenshot_source(records, after_sha, text(selected, "after_evidence_id"))?;
        let status = match text(result, "status") {
            Some("identical") => "unchanged", Some("different") => "changed", Some("dimension_mismatch") => "unknown",
            Some(value) => return Err(format!("Unsupported screenshot comparison status: {value}")), None => return Err("Screenshot comparison result has no status".into()),
        };
        if status == "unknown" { observation_limitations.push("Screenshot dimensions differ; a pixel comparison is unavailable.".into()); }
        ((vec![before], vec![after]), status.to_owned())
    } else {
        let sides = comparison_sides(evidence)?;
        let status = match operation {
            "compare_process_captures" => {
                if dimension == "overall" {
                    if text(result, "status") == Some("unchanged") && text(get(result, "first_divergence"), "status") == Some("unknown") {
                        observation_limitations.push(text(get(result, "first_divergence"), "reason").unwrap_or("Process comparison has incomplete divergence coverage.").to_owned());
                        "unknown".to_owned()
                    } else { normalize_observed_status(text(result, "status").ok_or("Process comparison result has no status")?)? }
                } else { normalize_observed_status(text(result, dimension).ok_or_else(|| format!("Process comparison dimension missing: {dimension}"))?)? }
            }
            "compare_functions" => {
                if dimension == "overall" {
                    selected_dimensions = vec!["overall".into()];
                    for item in array(result, "dimensions").unwrap_or(&[]) {
                        selected_dimensions.push(text(item, "dimension").unwrap_or("").to_owned());
                        observation_limitations.extend(text_vec(item, "limitations"));
                    }
                    independent_function_change = text(get(result, "function_match"), "status") == Some("mismatched")
                        || (text(get(result, "function_match"), "status") == Some("matched") && array(result, "dimensions").unwrap_or(&[]).iter().any(|item| text(item, "dimension") != Some("calls") && text(item, "status") == Some("changed")));
                    normalize_observed_status(text(result, "status").ok_or("Function comparison result has no status")?)?
                } else {
                    let item = array(result, "dimensions").unwrap_or(&[]).iter().find(|item| text(item, "dimension") == Some(dimension)).ok_or("Function comparison dimension missing")?;
                    observation_limitations.extend(text_vec(item, "limitations"));
                    normalize_observed_status(text(item, "status").ok_or("Function comparison dimension has no status")?)?
                }
            }
            "compare_artifacts" => normalize_observed_status(text(result, "status").ok_or("Artifact comparison result has no status")?)?,
            _ => return Err("Unsupported comparison operation".into()),
        };
        (sides, status)
    };
    let _ = kind;
    Ok((sides, (observed, unique_strings(observation_limitations)), selected_dimensions, independent_function_change))
}

fn normalize_observed_status(status: &str) -> Result<String> {
    match status {
        "unchanged" | "added" | "removed" | "changed" | "truncated" | "unknown" | "contradiction" => Ok(status.to_owned()),
        other => Err(format!("Comparison status is outside the reconstruction contract: {other}")),
    }
}

fn comparison_sides(evidence: &Json) -> Result<(Vec<String>, Vec<String>)> {
    let parameters = get(evidence, "parameters");
    let left_one = text(parameters, "left_evidence_id").map(str::to_owned);
    let right_one = text(parameters, "right_evidence_id").map(str::to_owned);
    let left_many = array(parameters, "left_evidence_ids").map(|items| items.iter().map(|item| item.text().map(str::to_owned)).collect::<Result<Vec<_>>>()).transpose()?;
    let right_many = array(parameters, "right_evidence_ids").map(|items| items.iter().map(|item| item.text().map(str::to_owned)).collect::<Result<Vec<_>>>()).transpose()?;
    if left_one.is_some() != right_one.is_some() || left_many.is_some() != right_many.is_some() { return Err("Comparison Evidence source representation omitted one side".into()); }
    let select = |one: Option<String>, many: Option<Vec<String>>| -> Result<Vec<String>> {
        if let (Some(single), Some(multiple)) = (&one, &many) { if multiple.len() != 1 || multiple[0] != *single { return Err("Comparison Evidence source representations disagree".into()); } }
        let mut selected = one.map(|value| vec![value]).or(many).unwrap_or_default();
        if selected.is_empty() || selected.iter().collect::<BTreeSet<_>>().len() != selected.len() { return Err("Comparison Evidence omitted sources or repeats a source within one side".into()); }
        selected.sort();
        Ok(selected)
    };
    Ok((select(left_one, left_many)?, select(right_one, right_many)?))
}

fn select_screenshot_source(records: &BTreeMap<String, &Json>, sha: &str, selected: Option<&str>) -> Result<String> {
    let mut matches = records.values().filter(|record| text(record, "operation") == Some("capture_web_screenshot")
        && text(record, "predicate_type") == Some("rea.web-screenshot")
        && text(get(get(record, "normalized_result"), "artifact"), "sha256") == Some(sha))
        .filter_map(|record| text(record, "evidence_id").map(str::to_owned)).collect::<Vec<_>>();
    matches.sort();
    if let Some(id) = selected {
        if matches.iter().any(|value| value == id) { return Ok(id.to_owned()); }
        return Err(format!("Screenshot comparison capture Evidence does not match its artifact digest or is missing from the bundle ({id})"));
    }
    if matches.len() != 1 { return Err("Screenshot comparison artifact does not identify exactly one captured Evidence record; provide source_evidence when the digest is ambiguous".into()); }
    Ok(matches.remove(0))
}

fn validate_source_types(kind: &str, sources: &[&Json]) -> Result<()> {
    for source in sources {
        let valid = match kind {
            "behavioral" => text(source, "operation") == Some("capture_process_scenario") && text(source, "predicate_type") == Some("rea.process-capture"),
            "structural-function" => text(source, "operation") == Some("analyze_function") && text(source, "predicate_type") == Some("rea.analysis"),
            "structural-artifact" => ["inventory_artifact", "inspect_artifact"].contains(&text(source, "operation").unwrap_or("")) && text(source, "predicate_type") == Some("rea.analysis"),
            "visual" => text(source, "operation") == Some("capture_web_screenshot") && text(source, "predicate_type") == Some("rea.web-screenshot"),
            _ => false,
        };
        if !valid { return Err("Comparison source Evidence has an unexpected observation type".into()); }
    }
    Ok(())
}

fn function_call_coverage(source: &Json) -> (Vec<String>, Vec<String>) {
    let coverage = get(source, "relationship_coverage");
    let mut blockers = match text(coverage, "status") {
        Some("complete") => Vec::new(),
        Some("partial") => text_vec(coverage, "limitations"),
        Some("unknown") => vec![text(coverage, "reason").unwrap_or("Provider did not establish relationship coverage.").to_owned()],
        _ => vec!["Provider did not report relationship coverage.".into()],
    };
    let dossier = get(source, "normalized_result");
    for unresolved in array(dossier, "unresolved_calls").unwrap_or(&[]) {
        blockers.push(format!("Unresolved call at {}: {}", text(unresolved, "address").unwrap_or("unknown address"), text(unresolved, "reason").unwrap_or("destination was unresolved")));
    }
    let mut missing = Vec::new();
    let mut discovery_limitations = Vec::new();
    for direction in ["callers", "callees"] {
        let discovery = get(get(coverage, "discovery"), direction);
        match text(discovery, "status") {
            Some("complete") => {}
            Some(status) => {
                if let Some(reason) = text(discovery, "reason") {
                    discovery_limitations.push(format!("Static direct-call discovery for {direction} is {status}: {reason}"));
                } else { missing.push(direction); }
            }
            None => missing.push(direction),
        }
    }
    if !missing.is_empty() { discovery_limitations.push(format!("Static direct-call discovery is not established for {}.", missing.join(" and "))); }
    blockers.extend(discovery_limitations);
    (unique_strings(blockers), unique_strings(text_vec(coverage, "diagnostics")))
}

fn process_source_coverage(kind: &str, dimension: &str, sources: &[&Json], observed: &str) -> Vec<String> {
    if kind != "behavioral" || ["changed", "added", "removed", "contradiction"].contains(&observed) { return Vec::new(); }
    let dimensions: &[&str] = if dimension == "overall" { &["terminal", "interaction", "exit", "filesystem", "process"] } else { std::slice::from_ref(&dimension) };
    let mut blockers = Vec::new();
    for source in sources {
        let capture = get(source, "normalized_result");
        let details = get(capture, "truncation_details");
        let truncated = |collection: &str| {
            let value = get(details, collection);
            u64_value(get(value, "observed_frames")).zip(u64_value(get(value, "retained_frames"))).is_some_and(|(observed, retained)| observed > retained)
        };
        for selected in dimensions {
            let incomplete = match *selected {
                "terminal" => truncated("raw_terminal") || truncated("rendered_terminal") || u64_value(get(get(details, "normalized_terminal"), "omitted_frames")).unwrap_or(0) > 0 || u64_value(get(get(details, "rendered_terminal"), "unknown_size_frames")).unwrap_or(0) > 0,
                "interaction" | "exit" => false,
                "process" => matches!(get(get(details, "process"), "sampling_partial"), Bool(true)),
                "filesystem" => ["filesystem_before", "filesystem_after"].iter().any(|field| {
                    let coverage = get(details, field);
                    matches!(get(coverage, "enumeration_truncated"), Bool(true))
                        || array(coverage, "enumeration_omissions").is_some_and(|items| !items.is_empty())
                        || array(coverage, "hash_omissions").is_some_and(|items| !items.is_empty())
                }),
                _ => false,
            };
            if incomplete { blockers.push(format!("Source {}: {selected} observation coverage is incomplete.", text(source, "evidence_id").unwrap_or(""))); }
        }
    }
    unique_strings(blockers)
}

fn artifact_source_replay(sides: &(Vec<String>, Vec<String>), records: &BTreeMap<String, &Json>, comparison: &Json, observed: &str) -> Result<Vec<String>> {
    let select = |ids: &[String]| -> Result<Json> {
        let source = ids.iter().filter_map(|id| records.get(id).copied()).find(|record| text(record, "operation") == Some("inspect_artifact"))
            .or_else(|| ids.iter().filter_map(|id| records.get(id).copied()).find(|record| text(record, "operation") == Some("inventory_artifact")))
            .ok_or("Artifact comparison source has no inventory Evidence")?;
        Ok((*source).clone())
    };
    let left = select(&sides.0)?;
    let right = select(&sides.1)?;
    let replay = crate::compare_artifacts::call("compare_artifacts", &obj(vec![("left", left), ("right", right)]))?;
    let replay_evidence = get(&replay, "evidence");
    let replay_result = get(replay_evidence, "normalized_result");
    let recorded = get(comparison, "normalized_result");
    if text(recorded, "left_manifest_id") != text(replay_result, "left_manifest_id") || text(recorded, "right_manifest_id") != text(replay_result, "right_manifest_id") {
        return Err("Artifact comparison manifest identities disagree with their source Evidence".into());
    }
    let replay_status = text(replay_result, "status").unwrap_or("unknown");
    Ok(if ["unchanged", "changed", "added", "removed", "contradiction"].contains(&observed) && replay_status != observed {
        vec!["Artifact source inventories do not corroborate the claimed comparison status.".into()]
    } else { Vec::new() })
}

fn screenshot_source_replay(sides: &(Vec<String>, Vec<String>), records: &BTreeMap<String, &Json>, comparison: &Json) -> Result<Vec<String>> {
    if sides.0.len() != 1 || sides.1.len() != 1 { return Err("Screenshot comparison must resolve exactly one capture for each side".into()); }
    let before = records.get(&sides.0[0]).copied().ok_or("Screenshot before Evidence is missing")?;
    let after = records.get(&sides.1[0]).copied().ok_or("Screenshot after Evidence is missing")?;
    let parameters = get(comparison, "parameters");
    let threshold = get(parameters, "channel_threshold");
    if u64_value(threshold).is_none_or(|value| value > 255) { return Err("Screenshot comparison channel threshold is invalid".into()); }
    let replay = crate::cdp_client::call("compare_web_screenshots", &obj(vec![
        ("before", get(get(before, "normalized_result"), "artifact").clone()),
        ("after", get(get(after, "normalized_result"), "artifact").clone()),
        ("channel_threshold", threshold.clone()),
    ]))?;
    let replay_result = get(&replay, "normalized_result");
    let mut blockers = Vec::new();
    for source in [before, after] {
        let completeness = get(get(source, "normalized_result"), "completeness");
        let status = text(completeness, "status").unwrap_or("unknown");
        let conditions = text_vec(completeness, "conditions");
        if status != "complete_within_window" || conditions.iter().any(|condition| condition != "complete_within_window") {
            let mut reasons = vec![status.to_owned()]; reasons.extend(conditions);
            blockers.push(format!("Source {}: Screenshot coverage is incomplete ({}).", text(source, "evidence_id").unwrap_or(""), unique_strings(reasons).join(", ")));
        }
        for limitation in text_vec(get(source, "normalized_result"), "limitations") {
            blockers.push(format!("Source {}: {limitation}", text(source, "evidence_id").unwrap_or("")));
        }
    }
    blockers.extend(text_vec(get(comparison, "normalized_result"), "limitations"));
    let without_limitations = |value: &Json| {
        let mut result = value.clone();
        if let Obj(fields) = &mut result { fields.remove("limitations"); }
        result
    };
    if !json_deep_equal(
        &without_limitations(get(comparison, "normalized_result")),
        &without_limitations(replay_result),
    ) {
        blockers.push("Retained screenshot pixels do not corroborate the recorded comparison.".into());
    }
    Ok(unique_strings(blockers))
}

fn json_deep_equal(left: &Json, right: &Json) -> bool {
    match (left, right) {
        (Null, Null) => true,
        (Bool(left), Bool(right)) => left == right,
        (Num(left), Num(right)) => match (left.parse::<f64>(), right.parse::<f64>()) {
            (Ok(left), Ok(right)) => left.to_bits() == right.to_bits(),
            _ => false,
        },
        (Str(left), Str(right)) => left == right,
        (Arr(left), Arr(right)) => left.len() == right.len()
            && left.iter().zip(right).all(|(left, right)| json_deep_equal(left, right)),
        (Obj(left), Obj(right)) => left.len() == right.len()
            && left.iter().all(|(key, left)| right.get(key).is_some_and(|right| json_deep_equal(left, right))),
        _ => false,
    }
}

fn authority_limitations(kind: &str, sources: &[&Json], sides: &(Vec<String>, Vec<String>)) -> Vec<String> {
    let required = if kind == "behavioral" { "controlled-replay" } else if kind == "visual" { "external-service" } else { "shipped-artifact" };
    let mut limitations = Vec::new();
    if sides.0.iter().any(|id| sides.1.contains(id)) { limitations.push("A source observation appears on both comparison sides; independent original and reconstruction observations are unavailable.".into()); }
    if sources.iter().any(|source| text(source, "authority") != Some(required) || if kind == "structural-function" { text(source, "confidence") == Some("inferred") } else { text(source, "confidence") != Some("observed") }) {
        limitations.push(format!("Source Evidence lacks qualifying {required} authority."));
    }
    if ["structural-function", "structural-artifact"].contains(&kind) && sources.iter().any(|source| text(get(get(source, "subject"), "identity"), "kind") != Some("file")) {
        limitations.push("Structural source artifact identity is unavailable.".into());
    }
    if kind == "behavioral" {
        let environment = sources.first().map(|source| get(source, "environment"));
        if environment.is_none_or(|value| value == &Null) || sources.iter().any(|source| get(source, "environment") != environment.unwrap_or(&Null)) {
            limitations.push("Controlled replay environments are unavailable or incompatible.".into());
        }
    }
    unique_strings(limitations)
}

fn reconstruction_unknown_heads(revisions: &[Json]) -> BTreeMap<String, &Json> {
    let mut heads = BTreeMap::<String, &Json>::new();
    for revision in revisions {
        let Some(id) = text(revision, "unknown_id") else { continue };
        let replace = heads.get(id).is_none_or(|current| u64_value(get(current, "revision")).unwrap_or(0) < u64_value(get(revision, "revision")).unwrap_or(0));
        if replace { heads.insert(id.to_owned(), revision); }
    }
    heads
}

fn relevant_reconstruction_unknowns<'a>(heads: &'a BTreeMap<String, &'a Json>, comparison_id: &str, source_ids: &[String], dimensions: &[String]) -> Vec<&'a Json> {
    let evidence: BTreeSet<String> = std::iter::once(comparison_id.to_owned()).chain(source_ids.iter().cloned()).collect();
    let mut relevant = BTreeSet::<String>::new();
    for (id, unknown) in heads {
        if text(unknown, "status") == Some("resolved") { continue; }
        let scope = get(unknown, "comparison_conclusion_scope");
        let applies = scope == &Null || (text(scope, "comparison_evidence_id") == Some(comparison_id)
            && (dimensions.iter().any(|dimension| dimension == "overall")
                || text_vec(scope, "dimensions").iter().any(|dimension| dimensions.contains(dimension))));
        let cites = text_vec(unknown, "supporting_evidence_ids").into_iter().chain(text_vec(unknown, "contradicting_evidence_ids")).any(|id| evidence.contains(&id));
        if applies && cites { relevant.insert(id.clone()); }
    }
    let mut pending = relevant.iter().cloned().collect::<Vec<_>>();
    while let Some(id) = pending.pop() {
        let Some(unknown) = heads.get(&id) else { continue };
        for relationship in array(unknown, "relationships").unwrap_or(&[]) {
            if text(relationship, "type") == Some("related-to") { continue; }
            let dependency = text(relationship, "unknown_id").unwrap_or("");
            if heads.get(dependency).is_some_and(|item| text(item, "status") != Some("resolved")) && relevant.insert(dependency.to_owned()) { pending.push(dependency.to_owned()); }
        }
    }
    relevant.into_iter().filter_map(|id| heads.get(&id).copied()).collect()
}

fn reconstruction_probe_output(results: &[Json], heads: &BTreeMap<String, &Json>) -> Vec<Json> {
    let mut groups = BTreeMap::<String, (String, String, BTreeSet<String>, BTreeSet<String>)>::new();
    for result in results.iter().filter(|item| text(item, "status") == Some("unknown")) {
        let kind = text(result, "kind").unwrap_or("");
        let unknown_ids = text_vec(result, "unknown_ids");
        let mut probes = unknown_ids.iter().filter_map(|id| heads.get(id)).flat_map(|unknown| array(unknown, "recommended_probes").unwrap_or(&[]).iter()).cloned().collect::<Vec<_>>();
        if probes.is_empty() {
            let (operation, rationale) = match kind {
                "behavioral" => ("capture_process_scenario", "Repeat both scenarios under one controlled environment."),
                "structural-function" => ("analyze_function", "Capture complete function dossiers under equal limits."),
                "visual" => ("capture_web_screenshot", "Capture both visible viewports under the same browser scope."),
                _ => ("inspect_artifact", "Capture complete artifact inventories under equal limits."),
            };
            probes.push(obj(vec![("operation", s(operation)), ("rationale", s(rationale))]));
        }
        for probe in probes {
            let (Some(operation), Some(rationale)) = (text(&probe, "operation"), text(&probe, "rationale")) else { continue };
            let key = format!("{operation}\0{rationale}");
            let entry = groups.entry(key).or_insert_with(|| (operation.to_owned(), rationale.to_owned(), BTreeSet::new(), BTreeSet::new()));
            entry.2.insert(text(result, "claim_id").unwrap_or("").to_owned());
            entry.3.extend(unknown_ids.iter().cloned());
        }
    }
    groups.into_values().map(|(operation, rationale, claims, unknowns)| obj(vec![
        ("operation", s(&operation)), ("rationale", s(&rationale)), ("claim_ids", str_array(claims)), ("unknown_ids", str_array(unknowns)),
    ])).collect()
}

fn probe_unknown_inputs(probes: &[Json]) -> Json {
    Arr(probes.iter().map(|probe| obj(vec![("operation", get(probe, "operation").clone()), ("rationale", get(probe, "rationale").clone())])).collect())
}

fn evidence_closure<'a>(direct: &[String], records: &BTreeMap<String, &'a Json>) -> Result<Vec<String>> {
    let mut closure = BTreeSet::new();
    let mut pending = direct.to_vec();
    while let Some(id) = pending.pop() {
        if !closure.insert(id.clone()) { continue; }
        let record = records.get(&id).ok_or_else(|| format!("Missing Evidence {id} from investigation Evidence closure"))?;
        pending.extend(text_vec(record, "evidence_links"));
    }
    Ok(closure.into_iter().collect())
}

fn same_string_set(left: &[String], right: &[String]) -> bool {
    let left = unique_strings(left.iter().cloned());
    let right = unique_strings(right.iter().cloned());
    left == right
}

fn unique_strings(values: impl IntoIterator<Item = String>) -> Vec<String> { values.into_iter().collect::<BTreeSet<_>>().into_iter().collect() }

fn text<'a>(value: &'a Json, key: &str) -> Option<&'a str> { get(value, key).text().ok() }
fn array<'a>(value: &'a Json, key: &str) -> Option<&'a [Json]> { get(value, key).array().ok().map(Vec::as_slice) }
fn u64_value(value: &Json) -> Option<u64> { match value { Num(raw) => raw.parse().ok(), _ => None } }
