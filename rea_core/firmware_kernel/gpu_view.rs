use super::*;

fn count(value: &Json, key: &str, default: u64, min: u64) -> Result<u64, String> {
    let n = match fields(value)?.get(key) {
        None => default,
        Some(Num(raw)) => raw.parse::<u64>().map_err(|_| format!("Invalid integer for {key}"))?,
        Some(_) => return Err(format!("Expected integer for {key}")),
    };
    if n < min || n > 9_007_199_254_740_991 { return Err(format!("{key} is outside its supported range")); }
    Ok(n)
}
fn strings(value: &Json, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(raw) = fields(value)?.get(key) else { return Ok(None) };
    raw.array()?.iter().map(|v| match v { Str(s) if !s.contains('\0') => Ok(s.clone()), _ => Err(format!("Expected text array for {key}")) }).collect::<Result<Vec<_>,_>>().map(Some)
}
fn json_array(values: Vec<String>) -> Json { Arr(values.into_iter().map(Str).collect()) }

pub(super) fn input_view(args: &Json) -> Result<Json, String> {
    let Some(view) = fields(args)?.get("view") else { return Ok(jobj(vec![("kind", jstr("summary"))])) };
    let collection = required_text(view, "collection")?;
    let mut out = vec![("kind", jstr("gpu-code-objects")), ("collection", jstr(&collection))];
    match collection.as_str() {
        "objects" | "kernels" | "targets" => {
            strict_keys(view, &["collection", "ids", "targets", "offset", "limit", "fields", "object_ids", "names"])?;
            out.push(("offset", jnum(count(view, "offset", 0, 0)?)));
            out.push(("limit", jnum(count(view, "limit", 32, 1)?)));
            for key in ["ids", "targets", "fields", "object_ids", "names"] {
                if let Some(values) = strings(view, key)? {
                    if matches!(key, "object_ids" | "names") && collection != "kernels" { return Err(format!("{key} are only valid for kernel views")); }
                    out.push((key, json_array(values)));
                }
            }
        }
        "ptx" => {
            strict_keys(view, &["collection", "object_id", "offset", "limit"])?;
            out.push(("object_id", jstr(required_text(view, "object_id")?)));
            out.push(("offset", jnum(count(view, "offset", 0, 0)?)));
            out.push(("limit", jnum(count(view, "limit", 4096, 1)?)));
        }
        _ => return Err("view.collection must be objects, kernels, ptx or targets".into()),
    }
    Ok(jobj(out))
}

fn shared(report: &Json, parent_id: &str) -> Result<(Vec<Json>, Vec<Json>, Json), String> {
    let mut limitations = std::collections::BTreeSet::new();
    for value in report.get("limitations")?.array()? { if let Str(s) = value { limitations.insert(s.clone()); } }
    let limitations: Vec<Json> = limitations.into_iter().map(Str).collect();
    let mut unknowns = vec![jstr("GPU execution, runtime compatibility and host launch sites were not inspected.")];
    if report.get("coverage")?.get("payloads")?.text()? != "complete" {
        unknowns.push(jstr("Kernel facts are incomplete outside successfully decoded selected payloads; consult object inspection states."));
    }
    let artifact = report.get("artifact")?;
    let projected_artifact = jobj(vec![("path", artifact.get("path")?.clone()), ("sha256", artifact.get("sha256")?.clone())]);
    let common = vec![
        ("parent_evidence_id", jstr(parent_id)),
        ("parent_operation", jstr("inspect_gpu_code_objects")),
        ("parent_digest", jstr(parent_id.strip_prefix("ev_").unwrap_or(parent_id))),
        ("artifact", projected_artifact),
        ("limitations", Arr(limitations.clone())),
        ("unknowns", Arr(unknowns)),
    ];
    Ok((limitations, common.iter().map(|(_,v)|v.clone()).collect(), jobj(common)))
}

#[derive(Default)]
struct TargetGroup { objects: usize, kernels: usize, encoded: u128, decoded: Option<u128>, kinds: [usize; 4], partial: bool }
fn target_rows(report: &Json) -> Result<Vec<Json>, String> {
    let objects = report.get("objects")?.array()?;
    let kernels = report.get("kernels")?.array()?;
    let mut kernel_counts = BTreeMap::<String,usize>::new();
    for row in kernels { if let Some(Str(id)) = row.get("object_id").ok() { *kernel_counts.entry(id.clone()).or_default() += 1; } }
    let mut groups = BTreeMap::<String,TargetGroup>::new(); let mut order = Vec::new();
    for object in objects {
        let Some(Str(kind)) = object.get("kind").ok() else { continue };
        if matches!(kind.as_str(), "cuda-fatbin" | "hip-bundle" | "llvm-offload-bundle" | "native-section" | "host") { continue; }
        let Some(Str(target)) = object.get("target").ok() else { continue };
        let group = groups.entry(target.clone()).or_insert_with(|| { order.push(target.clone()); TargetGroup { decoded: Some(0), ..TargetGroup::default() } });
        group.objects += 1;
        if let Some(Str(id)) = object.get("id").ok() { group.kernels += kernel_counts.get(id).copied().unwrap_or(0); }
        if let Some(Num(bytes)) = object.get("encoded_size").ok() { group.encoded = group.encoded.saturating_add(bytes.parse::<u128>().unwrap_or(0)); }
        match object.get("decoded_size").ok() {
            Some(Num(bytes)) => if let Some(total) = group.decoded.as_mut() { *total = total.saturating_add(bytes.parse::<u128>().unwrap_or(0)); },
            _ => group.decoded = None,
        }
        match kind.as_str() { "ptx" => group.kinds[0] += 1, "cubin" => group.kinds[1] += 1, "amdgpu" => group.kinds[2] += 1, _ => group.kinds[3] += 1 }
        if report.get("analysis").and_then(Json::text).ok() == Some("kernels") && object.get("inspection").and_then(Json::text).ok() != Some("complete") { group.partial = true; }
    }
    Ok(order.into_iter().filter_map(|target| groups.get(&target).map(|g| {
        let by_kind = jobj(vec![("ptx", jnum(g.kinds[0] as u64)), ("cubin", jnum(g.kinds[1] as u64)), ("amdgpu", jnum(g.kinds[2] as u64)), ("unknown", jnum(g.kinds[3] as u64))]);
        jobj(vec![("id", jstr(format!("target:{}", jstr(&target).string()))), ("target", jstr(&target)), ("confidence", jstr("derived")), ("object_count", jnum(g.objects as u64)), ("kernel_count", jnum(g.kernels as u64)), ("encoded_bytes", jstr(g.encoded.to_string())), ("decoded_bytes", g.decoded.map(|n|jstr(n.to_string())).unwrap_or(Null)), ("kernel_coverage", jstr(if report.get("analysis").and_then(Json::text).ok() == Some("inventory") { "not-requested" } else if g.partial { "partial" } else { "complete" })), ("by_kind", by_kind)])
    })).collect())
}

fn page_coverage(offset: usize, examined: usize, total: usize) -> Json {
    let exhausted = offset >= total || offset.saturating_add(examined) >= total;
    jobj(vec![("status", jstr(if examined == 0 { "empty" } else { "page" })), ("examined", jnum(examined as u64)), ("total", jnum(total as u64)), ("next_offset", if exhausted { Null } else { jnum(offset.saturating_add(examined) as u64) }), ("exhausted", jbool(exhausted))])
}

pub(super) fn project(report: &Json, parent_id: &str, view: &Json) -> Result<Json, String> {
    let (limitations, common, _) = shared(report, parent_id)?;
    let common_value = |name: &str| -> Json { common[match name { "parent_evidence_id"=>0,"parent_operation"=>1,"parent_digest"=>2,"artifact"=>3,"limitations"=>4,_=>5}].clone() };
    match required_text(view, "kind")?.as_str() {
        "summary" => {
            let objects = report.get("objects")?.array()?; let kernels = report.get("kernels")?.array()?; let artifacts = report.get("ptx_artifacts")?.array()?;
            let mut summary = match report { Obj(map) => map.iter().filter(|(k,_)| !matches!(k.as_str(), "objects"|"kernels"|"ptx_artifacts")).map(|(k,v)|(k.clone(),v.clone())).collect::<BTreeMap<_,_>>(), _ => BTreeMap::new() };
            let mut target_preview = Vec::new();
            for object in objects { if let Some(Str(target)) = object.get("target").ok() { if !target_preview.contains(target) { target_preview.push(target.clone()); } } }
            summary.insert("counts".into(), jobj(vec![("objects",jnum(objects.len() as u64)),("kernels",jnum(kernels.len() as u64)),("ptx_artifacts",jnum(artifacts.len() as u64)),("targets",jnum(target_preview.len() as u64))]));
            summary.insert("target_preview".into(), Arr(target_preview.iter().take(8).map(|s|jstr(s.chars().take(256).collect::<String>())).collect()));
            summary.insert("limitations".into(), Arr(limitations.clone()));
            Ok(jobj(vec![("kind",jstr("summary")),("view",view.clone()),("parent_evidence_id",common_value("parent_evidence_id")),("parent_operation",common_value("parent_operation")),("parent_digest",common_value("parent_digest")),("artifact",common_value("artifact")),("limitations",common_value("limitations")),("unknowns",common[5].clone()),("summary",Obj(summary.into())),("coverage",jobj(vec![("status",jstr("complete-within-view")),("examined",jnum(objects.len() as u64)),("total",jnum(objects.len() as u64)),("next_offset",Null),("exhausted",jbool(true))]))]))
        }
        "gpu-code-objects" => {
            let collection = required_text(view, "collection")?; let offset = count(view,"offset",0,0)? as usize; let limit = count(view,"limit",if collection=="ptx"{4096}else{32},1)? as usize;
            if collection == "ptx" {
                let object_id = required_text(view,"object_id")?;
                let artifact = report.get("ptx_artifacts")?.array()?.iter().find(|r|r.get("object_id").and_then(Json::text).ok()==Some(object_id.as_str())).ok_or("No retained PTX artifact exists for this object; inspect a selected PTX payload with analysis kernels")?;
                let text = match artifact.get("text")? { Str(s)=>s, _=>return Err("Retained PTX artifact text is unavailable".into()) };
                let units:Vec<u16>=text.encode_utf16().collect(); if offset>units.len(){return Err("PTX text offset exceeds the retained artifact".into());} let end=offset.saturating_add(limit).min(units.len());
                let split=|i:usize|i>0&&i<units.len()&&(0xd800..=0xdbff).contains(&units[i-1])&&(0xdc00..=0xdfff).contains(&units[i]);
                if split(offset)||split(end){return Err("PTX text page must end and start on Unicode scalar boundaries; offsets use UTF-16 code units".into());}
                let page=String::from_utf16(&units[offset..end]).map_err(|_|"PTX text page splits a Unicode scalar")?; if page.len()>1_048_576{return Err("PTX page exceeds the 1 MiB response budget; lower limit".into());}
                let ptx=jobj(vec![("artifact_id",artifact.get("id")?.clone()),("object_id",jstr(object_id)),("sha256",artifact.get("sha256")?.clone()),("byte_length",artifact.get("byte_length")?.clone()),("text",jstr(&page)),("offset",jnum(offset as u64)),("offset_unit",jstr("utf16-code-unit"))]);
                return Ok(jobj(vec![("kind",jstr("gpu-code-objects")),("view",view.clone()),("parent_evidence_id",common_value("parent_evidence_id")),("parent_operation",common_value("parent_operation")),("parent_digest",common_value("parent_digest")),("artifact",common_value("artifact")),("limitations",common_value("limitations")),("unknowns",common[5].clone()),("source_coverage",report.get("coverage")?.clone()),("items",Arr(Vec::new())),("ptx",ptx),("coverage",page_coverage(offset,page.encode_utf16().count(),units.len()))]));
            }
            let objects=report.get("objects")?.array()?; let kernels=report.get("kernels")?.array()?; let targets=target_rows(report)?;
            let rows=match collection.as_str(){"objects"=>objects.clone(),"kernels"=>kernels.clone(),"targets"=>targets,_=>return Err("view.collection must be objects, kernels, ptx or targets".into())};
            let ids=strings(view,"ids")?; let target_filter=strings(view,"targets")?; let object_ids=strings(view,"object_ids")?; let names=strings(view,"names")?; let selected_fields=strings(view,"fields")?;
            let default_fields=if collection=="kernels"{Some(["id","object_id","name","parameter_count","parameter_bytes","registers","shared_bytes","private_bytes","location","limitations"].into_iter().map(str::to_string).collect::<Vec<_>>())}else{None}; let fields=selected_fields.or(default_fields);
            let mut matches=Vec::new();
            for row in rows {
                let id=row.get("id").and_then(Json::text).ok(); if ids.as_ref().is_some_and(|v|!v.iter().any(|x|Some(x.as_str())==id)){continue;}
                if collection=="kernels" { let oid=row.get("object_id").and_then(Json::text).ok();let name=row.get("name").and_then(Json::text).ok(); if object_ids.as_ref().is_some_and(|v|!v.iter().any(|x|Some(x.as_str())==oid))||names.as_ref().is_some_and(|v|!v.iter().any(|x|Some(x.as_str())==name)){continue;} }
                if let Some(filters)=&target_filter { let target=row.get("target").and_then(Json::text).ok().or_else(||{let oid=row.get("object_id").and_then(Json::text).ok()?;objects.iter().find(|o|o.get("id").and_then(Json::text).ok()==Some(oid))?.get("target").and_then(Json::text).ok()}); if target.is_none_or(|t|!filters.iter().any(|x|x==t)){continue;} }
                matches.push(row);
            }
            let page=matches.iter().skip(offset).take(limit).map(|row|{let mut fields_out=Vec::new();if let Obj(map)=row{for(k,v)in map{let mandatory=match collection.as_str(){"objects"=>matches!(k.as_str(),"id"|"location"|"metadata_location"|"kind"|"target"|"payload_target"|"target_consistency"|"inspection"),"kernels"=>matches!(k.as_str(),"id"|"object_id"|"location"|"sources"|"representation"),_=>matches!(k.as_str(),"id"|"target"|"confidence"|"kernel_coverage")};if mandatory||fields.as_ref().is_none_or(|set|set.iter().any(|s|s==k)){fields_out.push((k.as_str(),v.clone()));}}}jobj(fields_out)}).collect::<Vec<_>>();
            Ok(jobj(vec![("kind",jstr("gpu-code-objects")),("view",view.clone()),("parent_evidence_id",common_value("parent_evidence_id")),("parent_operation",common_value("parent_operation")),("parent_digest",common_value("parent_digest")),("artifact",common_value("artifact")),("limitations",common_value("limitations")),("unknowns",common[5].clone()),("source_coverage",report.get("coverage")?.clone()),("items",Arr(page.clone())),("ptx",Null),("coverage",page_coverage(offset,page.len(),matches.len()))]))
        }
        _ => Err("Unsupported GPU analysis view".into()),
    }
}

pub(super) fn evidence(parent:&Json,result:Json,view:&Json)->Json{
    let parent_id=parent.get("evidence_id").and_then(Json::text).unwrap_or("");let subject=parent.get("subject").cloned().unwrap_or(Null);
    let path=result.get("artifact").and_then(|v|v.get("path")).and_then(Json::text).unwrap_or("");let locations=if path.is_empty(){Arr(Vec::new())}else{Arr(vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(path))])])};
    let provider=jobj(vec![("id",jstr("rea-analysis-view")),("name",jstr("REA analysis view projection")),("version",jstr("1"))]);let parameters=jobj(vec![("parent_evidence_id",jstr(parent_id)),("view",view.clone())]);let limitations=result.get("limitations").cloned().unwrap_or(Arr(Vec::new()));let confidence=if parent.get("confidence").and_then(Json::text).ok()==Some("inferred"){jstr("inferred")}else{jstr("derived")};let authority=parent.get("authority").cloned().unwrap_or_else(|_|jstr("shipped-artifact"));let environment=parent.get("environment").cloned().unwrap_or(Null);let links=Arr(vec![jstr(parent_id)]);
    // The identifier is the canonical digest of the record's own semantic fields, so this projection and every verifier of the record share one derivation.
    crate::evidence_bundle::seal_evidence_record(jobj(vec![("evidence_format",jnum(2)),("subject",subject),("provider",provider),("analysis_profile",Null),("predicate_type",jstr("rea.analysis-view")),("operation",jstr("inspect_analysis_view")),("parameters",parameters),("raw_result",Null),("normalized_result",result),("confidence",confidence),("authority",authority),("environment",environment),("limitations",limitations),("relationship_coverage",Null),("locations",locations),("evidence_links",links)]))
}
