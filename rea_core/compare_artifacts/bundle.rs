use super::*;
use super::evidence as ev;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

struct Bundle { value: Json, records: Vec<Json>, unknowns: Vec<Json>, digest: String }

pub fn call(args: &Json) -> Result<Json> {
    super::strict_object(args, &["left_bundle_path", "right_bundle_path"], &["record_pairs"])?;
    let left_path = super::required_text(args, "left_bundle_path")?;
    let right_path = super::required_text(args, "right_bundle_path")?;
    for (key, path) in [("left_bundle_path", left_path), ("right_bundle_path", right_path)] {
        if path.is_empty() { return Err(format!("{key} is empty")); }
        if path.contains('\0') { return Err(format!("{key} contains a null character")); }
        if !Path::new(path).is_absolute() { return Err(format!("{key} must be an absolute path")); }
    }
    let pairs = parse_pairs(args)?;
    let left = read_bundle(left_path)?;
    let right = read_bundle(right_path)?;
    let result = compare(&left, &right, &pairs)?;
    let mut source_records = Vec::new();
    let mut seen = BTreeSet::new();
    for record in left.records.iter().chain(right.records.iter()) {
        let id = ev::text(record, "evidence_id").unwrap_or("");
        if seen.insert(id.to_owned()) { source_records.push(record.clone()); }
    }
    let linked = source_records.iter().filter_map(|record| ev::text(record, "evidence_id").map(str::to_owned)).collect::<Vec<_>>();
    let limitations = ev::array(&result, "limitations").unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect();
    let parameters = obj(vec![
        ("left_bundle_sha256", s(&left.digest)),
        ("right_bundle_sha256", s(&right.digest)),
        ("record_pairs", pairs_json(&pairs)),
    ]);
    let evidence = ev::make_evidence("rea.bundle-comparison", "compare_bundles", "rea-bundle-comparison", "REA Evidence bundle comparison", "1", parameters, result, limitations, linked);
    ev::execution_output(evidence, source_records, None)
}

fn parse_pairs(args: &Json) -> Result<Vec<(String, String)>> {
    let Some(value) = (match args { Obj(fields) => fields.get("record_pairs"), _ => None }) else { return Ok(Vec::new()) };
    let pairs = value.array()?;
    let mut output = Vec::new();
    for (index, pair) in pairs.iter().enumerate() {
        let fields = match pair { Obj(fields) => fields, _ => return Err(format!("record_pairs[{index}] must be an object")) };
        if fields.keys().any(|key| !matches!(key.as_str(), "left_evidence_id" | "right_evidence_id")) { return Err(format!("record_pairs[{index}] contains an unrecognized field")); }
        let left = ev::text(pair, "left_evidence_id").ok_or_else(|| format!("record_pairs[{index}].left_evidence_id is required"))?;
        let right = ev::text(pair, "right_evidence_id").ok_or_else(|| format!("record_pairs[{index}].right_evidence_id is required"))?;
        if !super::evidence_id(left) { return Err(format!("record_pairs[{index}].left_evidence_id is invalid")); }
        if !super::evidence_id(right) { return Err(format!("record_pairs[{index}].right_evidence_id is invalid")); }
        output.push((left.to_owned(), right.to_owned()));
    }
    Ok(output)
}

fn pairs_json(pairs: &[(String, String)]) -> Json {
    Arr(pairs.iter().map(|(left, right)| obj(vec![("left_evidence_id", s(left)), ("right_evidence_id", s(right))])).collect())
}

fn read_bundle(path: &str) -> Result<Bundle> {
    let raw_records = ev::read_evidence_file(path)?;
    if raw_records.len() == 1 && ev::has(&raw_records[0], "evidence_id") {
        let source = crate::parse(&std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?).map_err(|error| format!("Evidence bundle validation failed: {error}"))?;
        if ev::has(&source, "evidence_id") { return Err("Expected an Evidence bundle with records and manifest arrays, but this JSON is one Evidence record. Export a session bundle with the MCP export_evidence_bundle tool and supply that file.".into()); }
    }
    let source_text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    let value = crate::parse(&source_text).map_err(|error| format!("Evidence bundle validation failed: {error}"))?;
    if !matches!(value, Obj(_)) { return Err("Evidence bundle validation failed: Expected object".into()); }
    let expected = ["evidence_format", "artifacts", "providers", "environments", "scenarios", "captures", "unknowns", "records"];
    if !ev::keys_are(&value, &expected) { return Err("Evidence bundle validation failed: bundle sections do not match the bundle schema".into()); }
    if ev::u64_value(ev::get(&value, "evidence_format")) != Some(2) { return Err("Evidence bundle format is unsupported. Recreate or re-export the bundle, then try again.".into()); }
    let records = ev::array(&value, "records").ok_or("Evidence bundle validation failed: records must be an array")?.to_vec();
    let unknowns = ev::array(&value, "unknowns").ok_or("Evidence bundle validation failed: unknowns must be an array")?.to_vec();
    for name in ["artifacts", "providers", "environments", "scenarios", "captures"] { if ev::array(&value, name).is_none() { return Err(format!("Evidence bundle validation failed: {name} must be an array")); } }
    let mut ids = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        let authenticated = ev::authenticate(record).map_err(|message| format!("Evidence bundle validation failed at records[{index}]: {message}"))?;
        if !ids.insert(authenticated.id.clone()) { return Err("Evidence bundle contains duplicate record IDs".into()); }
    }
    let mut unknown_ids = BTreeSet::new();
    for (index, unknown) in unknowns.iter().enumerate() { validate_unknown(unknown).map_err(|message| format!("Evidence bundle validation failed at unknowns[{index}]: {message}"))?; unknown_ids.insert(ev::text(unknown, "unknown_id").unwrap_or("").to_owned()); }
    validate_unknown_graph(&unknowns, &records)?;
    let canonical = make_bundle(records.clone(), unknowns.clone());
    if ev::canonical_json(&canonical) != ev::canonical_json(&value) {
        return Err("Evidence bundle sections are not canonical: artifacts, providers, environments, scenarios, captures, unknowns, records".into());
    }
    Ok(Bundle { digest: ev::digest_json(&value), value, records, unknowns })
}

fn make_bundle(mut records: Vec<Json>, mut unknowns: Vec<Json>) -> Json {
    records.sort_by(|a, b| ev::text(a, "evidence_id").unwrap_or("").cmp(ev::text(b, "evidence_id").unwrap_or("")));
    unknowns.sort_by(|a, b| ev::text(a, "unknown_id").unwrap_or("").cmp(ev::text(b, "unknown_id").unwrap_or(""))
        .then_with(|| ev::u64_value(ev::get(a, "revision")).cmp(&ev::u64_value(ev::get(b, "revision")))));
    let mut artifacts = Vec::new(); let mut providers = Vec::new(); let mut environments = Vec::new(); let mut scenarios = Vec::new(); let mut captures = Vec::new();
    for record in &records {
        let subject = ev::get(record, "subject"); let identity = ev::get(subject, "identity");
        if ev::text(identity, "kind") == Some("file") {
            artifacts.push(obj(vec![("digest", obj(vec![("sha256", ev::get(identity, "sha256").clone())])), ("format", ev::get(identity, "format").clone()), ("architecture", ev::get(identity, "architecture").clone())]));
        }
        providers.push(ev::get(record, "provider").clone());
        if ev::get(record, "environment") != &Null { environments.push(ev::get(record, "environment").clone()); }
        if ev::text(record, "authority") == Some("controlled-replay") { scenarios.push(obj(vec![("evidence_id", ev::get(record, "evidence_id").clone()), ("operation", ev::get(record, "operation").clone()), ("authority", ev::get(record, "authority").clone())])); }
        if ev::text(record, "predicate_type") == Some("rea.process-capture") { captures.push(obj(vec![("evidence_id", ev::get(record, "evidence_id").clone()), ("predicate_type", ev::get(record, "predicate_type").clone())])); }
    }
    artifacts = unique_sorted_json(artifacts); providers = unique_sorted_json(providers); environments = unique_sorted_json(environments);
    scenarios.sort_by(|a,b| ev::text(a,"evidence_id").unwrap_or("").cmp(ev::text(b,"evidence_id").unwrap_or("")));
    captures.sort_by(|a,b| ev::text(a,"evidence_id").unwrap_or("").cmp(ev::text(b,"evidence_id").unwrap_or("")));
    obj(vec![("evidence_format", Num("2".into())), ("artifacts", Arr(artifacts)), ("providers", Arr(providers)), ("environments", Arr(environments)), ("scenarios", Arr(scenarios)), ("captures", Arr(captures)), ("unknowns", Arr(unknowns)), ("records", Arr(records))])
}

fn unique_sorted_json(values: Vec<Json>) -> Vec<Json> {
    let mut values = values.into_iter().map(|value| (ev::canonical_json(&value), value)).collect::<Vec<_>>();
    values.sort_by(|a,b| a.0.cmp(&b.0)); values.dedup_by(|a,b| a.0 == b.0); values.into_iter().map(|(_,value)| value).collect()
}

fn validate_unknown(value: &Json) -> Result<()> {
    let required = ["unknown_id", "revision", "previous_revision_digest", "revision_digest", "scope_digest", "question", "status", "severity", "domain", "supporting_evidence_ids", "contradicting_evidence_ids", "required_authority", "required_confidence", "required_environment", "recommended_probes", "relationships", "resolution", "mutation_evidence_ids"];
    if !matches!(value, Obj(fields) if required.iter().all(|key| fields.contains_key(*key)) && fields.keys().all(|key| required.contains(&key.as_str()) || key == "comparison_conclusion_scope")) { return Err("Residual unknown revision does not match its schema".into()); }
    let id = ev::text(value, "unknown_id").unwrap_or(""); let revision = ev::u64_value(ev::get(value,"revision")).ok_or("Residual unknown revision number is invalid")?;
    let previous = ev::get(value,"previous_revision_digest"); let digest = ev::text(value,"revision_digest").unwrap_or(""); let scope = ev::get(value,"scope_digest");
    if revision == 0 || !prefixed(id,"unk") || !ev::is_digest(digest) || (previous != &Null && !ev::get(value,"previous_revision_digest").text().is_ok_and(ev::is_digest)) || (scope != &Null && !scope.text().is_ok_and(ev::is_digest)) || ((revision==1)!=(previous==&Null)) || ev::text(value,"question").is_none_or(str::is_empty) || ev::text(value,"domain").is_none_or(str::is_empty) || !matches!(ev::text(value,"status"),Some("open"|"investigating"|"blocked"|"contradicted"|"resolved")) || !matches!(ev::text(value,"severity"),Some("low"|"medium"|"high"|"critical")) || !matches!(ev::text(value,"required_confidence"),Some("observed"|"derived"|"inferred")) { return Err("Residual unknown identity or revision facts are invalid".into()); }
    let mut support = BTreeSet::new(); let mut oppose = BTreeSet::new();
    for field in ["supporting_evidence_ids","contradicting_evidence_ids","mutation_evidence_ids"] {
        let values = ev::array(value,field).ok_or("Residual unknown evidence references must be arrays")?;
        if field == "mutation_evidence_ids" && values.is_empty() { return Err("Residual unknown mutation evidence is required".into()); }
        let mut unique = BTreeSet::new();
        for item in values { let id=item.text().map_err(|_| "Residual unknown Evidence ID is invalid")?; if !super::evidence_id(id)||!unique.insert(id.to_owned()) { return Err("Residual unknown Evidence ID is invalid or duplicated".into()); } if field=="supporting_evidence_ids" {support.insert(id.to_owned());} if field=="contradicting_evidence_ids" {oppose.insert(id.to_owned());} }
    }
    if support.iter().any(|id| oppose.contains(id)) { return Err("Evidence cannot simultaneously support and contradict".into()); }
    if ev::text(value,"status")==Some("contradicted") && oppose.is_empty() { return Err("Contradicted status requires contradicting Evidence".into()); }
    let probes = ev::array(value,"recommended_probes").ok_or("Residual unknown probes must be an array")?;
    if !probes.iter().all(|probe| ev::keys_are(probe,&["operation","rationale"])&&ev::text(probe,"operation").is_some_and(|x|!x.is_empty())&&ev::text(probe,"rationale").is_some_and(|x|!x.is_empty())) { return Err("Residual unknown probes are invalid".into()); }
    let relationships=ev::array(value,"relationships").ok_or("Residual unknown relationships must be an array")?; let mut relation_set=BTreeSet::new();
    for relation in relationships { let kind=ev::text(relation,"type").unwrap_or(""); let target=ev::text(relation,"unknown_id").unwrap_or(""); if !ev::keys_are(relation,&["type","unknown_id"])||!matches!(kind,"depends-on"|"related-to"|"contradicts")||!prefixed(target,"unk")||target==id||!relation_set.insert((kind.to_owned(),target.to_owned())) {return Err("Residual unknown relationships are invalid".into());} }
    let resolution=ev::get(value,"resolution"); if (ev::text(value,"status")==Some("resolved"))!=(resolution!=&Null) {return Err("Residual unknown resolution does not match status".into());}
    if resolution!=&Null { let disposition=ev::text(resolution,"disposition").unwrap_or("");let ids=ev::array(resolution,"evidence_ids").ok_or("Residual unknown resolution Evidence is invalid")?;if !ev::keys_are(resolution,&["disposition","rationale","evidence_ids"])||ev::text(resolution,"rationale").is_none_or(str::is_empty)||!matches!(disposition,"verified"|"withdrawn"|"out-of-scope")||(disposition=="verified"&&ids.is_empty())||!ids.iter().all(|item|item.text().is_ok_and(super::evidence_id)){return Err("Residual unknown resolution is invalid".into());} }
    let semantic=match value{Obj(fields)=>Obj(fields.iter().filter(|(key,_)|key.as_str()!="revision_digest").map(|(key,item)|(key.clone(),item.clone())).collect()),_=>Null};
    if ev::digest_json(&semantic)!=digest{return Err("Residual unknown revision digest does not match".into());}
    let mut immutable=BTreeMap::new(); immutable.insert("scope_digest".into(),scope.clone()); immutable.insert("domain".into(),s(ev::text(value,"domain").unwrap_or("").trim())); immutable.insert("question".into(),s(&ev::text(value,"question").unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" "))); if ev::has(value,"comparison_conclusion_scope"){immutable.insert("comparison_conclusion_scope".into(),ev::get(value,"comparison_conclusion_scope").clone());}
    if format!("unk_{}",ev::digest_json(&Obj(immutable.into())))!=id{return Err("Residual unknown ID does not match its immutable identity".into());}
    Ok(())
}

fn validate_unknown_graph(unknowns: &[Json], records: &[Json]) -> Result<()> {
    let record_ids=records.iter().filter_map(|record|ev::text(record,"evidence_id")).collect::<BTreeSet<_>>(); let mut histories:BTreeMap<String,Vec<&Json>>=BTreeMap::new();
    for unknown in unknowns { for field in ["supporting_evidence_ids","contradicting_evidence_ids","mutation_evidence_ids"] { for id in ev::array(unknown,field).unwrap_or(&[]) {let id=id.text().map_err(|_|"Residual unknown evidence reference is invalid")?;if !record_ids.contains(id){return Err(format!("Residual unknown references missing Evidence {id}"));}} } let id=ev::text(unknown,"unknown_id").unwrap_or("").to_owned();histories.entry(id).or_default().push(unknown); }
    for (id, revisions) in &histories { let mut ordered=revisions.clone();ordered.sort_by_key(|unknown|ev::u64_value(ev::get(unknown,"revision")).unwrap_or(0));for(index,unknown)in ordered.iter().enumerate(){if ev::u64_value(ev::get(unknown,"revision"))!=Some(index as u64+1){return Err(format!("Residual unknown revision history has a gap: {id}"));}if index>0&&ev::get(unknown,"previous_revision_digest")!=ev::get(ordered[index-1],"revision_digest"){return Err(format!("Residual unknown revision chain is invalid: {id}"));}} }
    for unknown in unknowns { for relation in ev::array(unknown,"relationships").unwrap_or(&[]) {let target=ev::text(relation,"unknown_id").unwrap_or("");if !histories.contains_key(target){return Err(format!("Residual unknown references missing question {target}"));}} }
    Ok(())
}

fn prefixed(value:&str,prefix:&str)->bool{value.starts_with(&format!("{prefix}_"))&&ev::is_digest(value.get(prefix.len()+1..).unwrap_or(""))}

fn compare(left:&Bundle,right:&Bundle,pairs:&[(String,String)])->Result<Json>{
    let left_ids=left.records.iter().filter_map(|record|ev::text(record,"evidence_id")).collect::<BTreeSet<_>>();let right_ids=right.records.iter().filter_map(|record|ev::text(record,"evidence_id")).collect::<BTreeSet<_>>();let mut paired_l=BTreeSet::new();let mut paired_r=BTreeSet::new();let mut record_changes=Vec::new();let mut changed=0usize;
    for(index,(l,r))in pairs.iter().enumerate(){if !left_ids.contains(l.as_str()){return Err(format!("Explicit pair references missing left evidence {l} (record_pairs[{index}].left_evidence_id)"));}if !right_ids.contains(r.as_str()){return Err(format!("Explicit pair references missing right evidence {r} (record_pairs[{index}].right_evidence_id)"));}if !paired_l.insert(l.clone()){return Err("Explicit evidence pairs must be one-to-one (record_pairs)".into());}if !paired_r.insert(r.clone()){return Err("Explicit evidence pairs must be one-to-one (record_pairs)".into());}if l==r{continue;}changed+=1;record_changes.push(change("evidence",&format!("pair:{l}:{r}"),"changed","observed_change",vec![l.clone()],vec![r.clone()],Some(&l[3..]),Some(&r[3..]),Vec::new()));}
    let common=left_ids.intersection(&right_ids).filter(|id|!paired_l.contains(**id)&&!paired_r.contains(**id)).count();let removed=left_ids.iter().filter(|id|!paired_l.contains(**id)&&(!right_ids.contains(**id)||paired_r.contains(**id))).copied().collect::<Vec<_>>();let added=right_ids.iter().filter(|id|!paired_r.contains(**id)&&(!left_ids.contains(**id)||paired_l.contains(**id))).copied().collect::<Vec<_>>();
    for id in removed{record_changes.push(change("evidence",id,"unknown","unresolved_branch",vec![id.to_owned()],Vec::new(),Some(&id[3..]),None,vec!["EvidenceBundle has no inventory completeness marker; one-sided membership may reflect incomplete capture.".into()]));}
    for id in added{record_changes.push(change("evidence",id,"unknown","unresolved_branch",Vec::new(),vec![id.to_owned()],None,Some(&id[3..]),vec!["EvidenceBundle has no inventory completeness marker; one-sided membership may reflect incomplete capture.".into()]));}
    let (unknown_changes,unknown_summary)=compare_unknowns(&left.unknowns,&right.unknowns);
    let mut changes=record_changes;changes.extend(unknown_changes);changes.sort_by(|a,b|change_key(a).cmp(&change_key(b)));
    let unresolved=changes.iter().filter(|item|ev::text(item,"conclusion_kind")!=Some("observed_change")).count();let status=if unresolved>0{"unknown"}else if !changes.is_empty(){"changed"}else{"unchanged"};
    let limitations=if changes.iter().any(|item|ev::array(item,"limitations").is_some_and(|items|!items.is_empty())){vec![s("EvidenceBundle has no inventory completeness marker; one-sided membership remains unknown.")]}else{Vec::new()};
    Ok(obj(vec![("status",s(status)),("left_bundle_sha256",s(&left.digest)),("right_bundle_sha256",s(&right.digest)),("summary",obj(vec![
        ("records_unchanged",Num((common+pairs.len()-changed).to_string())),("records_added",Num("0".into())),("records_removed",Num("0".into())),("records_changed",Num(changed.to_string())),
        ("unknowns_unchanged",Num(unknown_summary.0.to_string())),("unknowns_added",Num(unknown_summary.1.to_string())),("unknowns_removed",Num(unknown_summary.2.to_string())),("unknowns_advanced",Num(unknown_summary.3.to_string())),("unknowns_diverged",Num(unknown_summary.4.to_string())),("unresolved",Num(unresolved.to_string()))])),("changes",Arr(changes)),("limitations",Arr(limitations))]))
}

fn compare_unknowns(left:&[Json],right:&[Json])->(Vec<Json>,(usize,usize,usize,usize,usize)){
    let mut lh:BTreeMap<&str,Vec<&Json>>=BTreeMap::new();let mut rh:BTreeMap<&str,Vec<&Json>>=BTreeMap::new();for item in left{lh.entry(ev::text(item,"unknown_id").unwrap_or("")).or_default().push(item);}for item in right{rh.entry(ev::text(item,"unknown_id").unwrap_or("")).or_default().push(item);}
    let ids=lh.keys().chain(rh.keys()).copied().collect::<BTreeSet<_>>();let(mut unchanged,added,removed,mut advanced,mut diverged)=(0,0,0,0,0);let mut changes=Vec::new();
    for id in ids{let l=lh.get(id);let r=rh.get(id);if l.is_none()||r.is_none(){let ls=l.map(|x|x.as_slice()).unwrap_or(&[]);let rs=r.map(|x|x.as_slice()).unwrap_or(&[]);changes.push(unknown_change(id,"unknown",ls,rs));continue;}let l=l.unwrap();let r=r.unwrap();let ld=l.iter().map(|item|ev::text(item,"revision_digest").unwrap_or("")).collect::<Vec<_>>();let rd=r.iter().map(|item|ev::text(item,"revision_digest").unwrap_or("")).collect::<Vec<_>>();if ld==rd{unchanged+=1;continue;}let is_prefix=(ld.len()<rd.len()&&ld.iter().zip(rd.iter()).all(|(a,b)|a==b))||(rd.len()<ld.len()&&rd.iter().zip(ld.iter()).all(|(a,b)|a==b));if is_prefix{advanced+=1;changes.push(unknown_change(id,"history_advanced",l,r));}else{diverged+=1;changes.push(unknown_change(id,"history_diverged",l,r));}}
    (changes,(unchanged,added,removed,advanced,diverged))
}

fn unknown_change(id:&str,classification:&str,left:&[&Json],right:&[&Json])->Json{
    let evidence_ids=|history:&[&Json]|{let mut ids=BTreeSet::new();for item in history{for field in ["supporting_evidence_ids","contradicting_evidence_ids","mutation_evidence_ids"]{for id in ev::array(item,field).unwrap_or(&[]){if let Ok(id)=id.text(){ids.insert(id.to_owned());}}}if let Json::Obj(resolution)=ev::get(item,"resolution"){if let Some(items)=resolution.get("evidence_ids").and_then(|v|v.array().ok()){for id in items{if let Ok(id)=id.text(){ids.insert(id.to_owned());}}}}}Arr(ids.into_iter().map(|id|s(&id)).collect())};
    let last=|history:&[&Json]|history.last().map(|item|ev::get(item,"revision_digest").clone()).unwrap_or(Null);
    let conclusion=match classification{"history_diverged"=>"contradiction","history_advanced"=>"observed_change",_=>"unresolved_branch"};let limits=if left.is_empty()||right.is_empty(){vec![s("EvidenceBundle has no inventory completeness marker; one-sided history membership remains unknown.")]}else{Vec::new()};
    obj(vec![("entity",s("residual_unknown")),("key",s(id)),("classification",s(classification)),("conclusion_kind",s(conclusion)),("left_evidence_ids",evidence_ids(left)),("right_evidence_ids",evidence_ids(right)),("left_digest",last(left)),("right_digest",last(right)),("limitations",Arr(limits))])
}

fn change(entity:&str,key:&str,classification:&str,conclusion:&str,left_ids:Vec<String>,right_ids:Vec<String>,left_digest:Option<&str>,right_digest:Option<&str>,limitations:Vec<String>)->Json{
    obj(vec![("entity",s(entity)),("key",s(key)),("classification",s(classification)),("conclusion_kind",s(conclusion)),("left_evidence_ids",Arr(left_ids.into_iter().map(|id|s(&id)).collect())),("right_evidence_ids",Arr(right_ids.into_iter().map(|id|s(&id)).collect())),("left_digest",left_digest.map(s).unwrap_or(Null)),("right_digest",right_digest.map(s).unwrap_or(Null)),("limitations",Arr(limitations.into_iter().map(|item|s(&item)).collect()))])
}

fn change_key(value:&Json)->String{["entity","key","classification"].iter().map(|key|ev::text(value,key).unwrap_or("")).chain([ev::text(value,"left_digest").unwrap_or(""),ev::text(value,"right_digest").unwrap_or("")]).collect::<Vec<_>>().join("\0")}
