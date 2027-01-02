//! Evidence-only comparison and cross-inventory matching.

use crate::Json;
use crate::Json::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "compare_functions" => compare_functions(args),
        "match_native_functions" => {
            let normalized = promote_session_inventory_inputs(args)?;
            match_native_functions(&normalized)
        }
        _ => Err(format!("Unknown tool: {tool}")),
    }
}

fn promote_session_inventory_inputs(args: &Json) -> Result<Json, String> {
    let Obj(fields) = args else { return Err("Expected an object".into()) };
    let mut normalized = fields.clone();
    let mut promoted = BTreeMap::<String, Json>::new();
    for side in ["left", "right"] {
        let record = args.get(side)?;
        if record.get("evidence_id").is_ok()
            || record.get("kind").ok().and_then(|value| value.text().ok()) == Some("retained-evidence")
            || record.get("operation").and_then(Json::text).ok() != Some("list_procedures")
        {
            continue;
        }
        let key = super::canonical_json(record)?;
        let evidence = if let Some(previous) = promoted.get(&key) {
            previous.clone()
        } else {
            let value = super::analysis::session_inventory_evidence(record)?;
            promoted.insert(key, value.clone());
            value
        };
        normalized.insert(side.into(), evidence);
    }
    Ok(Obj(normalized))
}

fn compare_functions(args: &Json) -> Result<Json, String> {
    let left_record = resolve_record(args.get("left")?)?;
    let right_record = resolve_record(args.get("right")?)?;
    let left = super::parse_function_snapshot(&left_record).map_err(|error| format!("Invalid left function Evidence: {error}"))?;
    let right = super::parse_function_snapshot(&right_record).map_err(|error| format!("Invalid right function Evidence: {error}"))?;
    let links = vec![left.evidence_id.clone(), right.evidence_id.clone()];
    let providers_differ = super::canonical_json(&left.provider)? != super::canonical_json(&right.provider)?;
    let coordinate_context = comparison_coordinate_context(&left, &right)?;
    let (match_result, same_identity) = function_match(&left, &right, coordinate_context)?;
    let mut dimensions = Vec::new();
    let left_identity = identity_projection(&left.dossier)?;
    let right_identity = identity_projection(&right.dossier)?;
    let left_procedure = left.dossier.get("procedure")?;
    let right_procedure = right.dossier.get("procedure")?;
    let identity = if !same_identity && (!stable_native_symbol(left_procedure) || !stable_native_symbol(right_procedure)) {
        unknown_dimension("identity", &links, Null, Null, vec!["Empty names, generated symbols and unknown symbol origins do not establish cross-version identity.".into()])
    } else {
        compare_values_dimension("identity", &left_identity, &right_identity, (Null, Null), &links, Vec::new(), providers_differ)?
    };
    dimensions.push(identity);

    let left_pseudo = left.dossier.get("pseudocode")?;
    let right_pseudo = right.dossier.get("pseudocode")?;
    dimensions.push(compare_text_dimension("pseudocode", left_pseudo, right_pseudo, &links, providers_differ, false)?);
    let left_assembly = joined_text(left.dossier.get("assembly")?)?;
    let right_assembly = joined_text(right.dossier.get("assembly")?)?;
    dimensions.push(compare_text_dimension("assembly", &left_assembly, &right_assembly, &links, providers_differ, true)?);

    let left_comments = comment_projection(&left.dossier)?;
    let right_comments = comment_projection(&right.dossier)?;
    let comments = match (left_comments, right_comments) {
        (Some(a), Some(b)) => compare_values_dimension("comments", &a, &b, (number(a.array()?.len()), number(b.array()?.len())), &links, Vec::new(), providers_differ)?,
        _ => unknown_dimension("comments", &links, number(left.dossier.get("comments")?.array()?.len()), number(right.dossier.get("comments")?.array()?.len()), vec!["Comment locations could not be normalized relative to the function.".into()]),
    };
    dimensions.push(apply_facet_limitations(comments, &left.dossier, &right.dossier, "comments", &links)?);

    let left_call_facts = relationship_facts(&left, "calls", coordinate_context)?;
    let right_call_facts = relationship_facts(&right, "calls", coordinate_context)?;
    let mut calls = compare_relationships("calls", left_call_facts, right_call_facts, &links, coordinate_context)?;
    let (left_blockers,left_call_diagnostics)=call_coverage_limitations(&left, "Left")?;
    let (right_blockers,right_call_diagnostics)=call_coverage_limitations(&right, "Right")?;
    let mut call_limits=left_blockers;call_limits.extend(right_blockers);call_limits.extend(left_call_diagnostics);call_limits.extend(right_call_diagnostics);
    if !call_limits.is_empty() {
        let count_left = calls.get("left_count")?.clone();
        let count_right = calls.get("right_count")?.clone();
        calls = unknown_dimension("calls", &links, count_left, count_right, call_limits);
    }
    calls = apply_facet_limitations(calls, &left.dossier, &right.dossier, "calls", &links)?;
    let left_discovery = call_discovery_status(left.coverage.as_ref());
    let right_discovery = call_discovery_status(right.coverage.as_ref());
    let discovery_status = if left_discovery == "partial" || right_discovery == "partial" { "partial" } else if left_discovery == "complete" && right_discovery == "complete" { "complete" } else { "unknown" };
    calls = with_discovery_status(calls, discovery_status);
    dimensions.push(calls);

    let left_ref_facts = relationship_facts(&left, "references", coordinate_context)?;
    let right_ref_facts = relationship_facts(&right, "references", coordinate_context)?;
    let references = compare_relationships("references", left_ref_facts, right_ref_facts, &links, coordinate_context)?;
    dimensions.push(apply_facet_limitations(references, &left.dossier, &right.dossier, "references", &links)?);

    let left_strings = strings_names_projection(&left.dossier)?;
    let right_strings = strings_names_projection(&right.dossier)?;
    let strings_names = match (left_strings, right_strings) {
        (Some((a, ac)), Some((b, bc))) => compare_values_dimension("strings_names", &a, &b, (number(ac), number(bc)), &links, Vec::new(), providers_differ)?,
        _ => unknown_dimension("strings_names", &links, Null, Null, vec!["Reference source locations could not be normalized to function offsets.".into()]),
    };
    dimensions.push(apply_facet_limitations(strings_names, &left.dossier, &right.dossier, "strings_names", &links)?);

    let left_blocks = left.dossier.get("basic_blocks")?.array()?;
    let right_blocks = right.dossier.get("basic_blocks")?.array()?;
    let left_cfg = cfg_topology(&left_blocks);
    let right_cfg = cfg_topology(&right_blocks);
    let cfg = match (left_cfg, right_cfg) {
        (Some(a), Some(b)) => compare_values_dimension("cfg", &a, &b, (number(a.array()?.len()), number(b.array()?.len())), &links, Vec::new(), providers_differ)?,
        _ => unknown_dimension("cfg", &links, number(left_blocks.len()), number(right_blocks.len()), vec!["CFG addresses could not be normalized to local block indices.".into()]),
    };
    dimensions.push(apply_facet_limitations(cfg, &left.dossier, &right.dossier, "cfg", &links)?);

    let similarity = super::similarity::similarity_dimension(&left, &right, &links)?;
    let similarity_summary = similarity.get("similarity").cloned().unwrap_or(Null);
    dimensions.push(similarity);

    let summary = dimensions.iter().fold((0usize,0usize,0usize), |mut counts, item| {
        match item.get("status").and_then(Json::text).unwrap_or("unknown") { "unchanged"=>counts.0+=1,"changed"=>counts.1+=1,_=>counts.2+=1 }
        counts
    });
    let dimension_statuses = dimensions.iter().map(|item| item.get("status").and_then(Json::text).unwrap_or("unknown")).collect::<Vec<_>>();
    let status = crate::comparison_status::function_comparison_status(match_result.get("status")?.text()?, &dimension_statuses);
    let changes = dimensions.iter().filter(|item| item.get("status").and_then(Json::text) != Ok("unchanged")).cloned().collect::<Vec<_>>();
    let mut limitations = left.limitations.iter().map(|value| format!("Left: {value}")).chain(right.limitations.iter().map(|value| format!("Right: {value}"))).collect::<Vec<_>>();
    if providers_differ { limitations.push("Provider-specific pseudocode and assembly representations were not equated.".into()); }
    limitations.push(super::similarity::MODEL_LIMITATION.into());
    limitations.sort(); limitations.dedup();
    let payload = object(vec![
        ("status", Str(status.into())), ("function_match", match_result),
        ("left_subject_sha256", left.target_identity.get("sha256")?.clone()), ("right_subject_sha256", right.target_identity.get("sha256")?.clone()),
        ("summary", object(vec![("unchanged", number(summary.0)), ("changed", number(summary.1)), ("unknown", number(summary.2))])),
        ("similarity", similarity_summary),
        ("dimensions", Arr(dimensions)), ("changes", Arr(changes)), ("limitations", strings(limitations.clone())),
    ]);
    let parameters = object(vec![
        ("left_evidence_id", Str(left.evidence_id.clone())),
        ("right_evidence_id", Str(right.evidence_id.clone())),
    ]);
    derived_evidence("compare_functions", "rea.function-comparison", &parameters, payload, links, limitations)
}

fn unknown_dimension(name:&str,links:&[String],left_count:Json,right_count:Json,limitations:Vec<String>)->Json{
    object(vec![("dimension",Str(name.into())),("status",Str("unknown".into())),("left_count",left_count),("right_count",right_count),
        ("left_digest",Null),("right_digest",Null),("text_delta",Null),("conclusion_kind",Str("unresolved_branch".into())),
        ("evidence_links",strings(links.to_vec())),("limitations",strings(limitations) )])
}

fn compare_values_dimension(name:&str,left:&Json,right:&Json,counts:(Json,Json),links:&[String],limitations:Vec<String>,providers_differ:bool)->Result<Json,String>{
    let equal=super::canonical_json(left)?==super::canonical_json(right)?;
    let status=if equal{"unchanged"}else{"changed"};
    Ok(object(vec![("dimension",Str(name.into())),("status",Str(status.into())),("left_count",counts.0),("right_count",counts.1),
        ("left_digest",Str(super::sha256_hex(super::canonical_json(left)?.as_bytes()))),("right_digest",Str(super::sha256_hex(super::canonical_json(right)?.as_bytes()))),
        ("text_delta",Null),("conclusion_kind",Str(if !equal&&providers_differ{"contradiction"}else{"derived_relationship"}.into())),
        ("evidence_links",strings(links.to_vec())),("limitations",strings(limitations))]))
}

fn compare_text_dimension(name:&str,left:&Json,right:&Json,links:&[String],providers_differ:bool,assembly:bool)->Result<Json,String>{
    let left_text=left.text()?;let right_text=right.text()?;
    let mut limitations=vec!["Exact provider text is compared without address or generated-name normalization; layout-only differences do not establish a behavior change.".into()];
    if assembly{limitations.push("Assembly is opaque provider text; relocation normalization is unavailable.".into());}
    if providers_differ{
        limitations.push("Exact text comparison requires one provider identity.".into());
        return Ok(unknown_dimension(name,links,number(left_text.chars().count()),number(right_text.chars().count()),limitations));
    }
    let Some(delta)=line_delta(left_text,right_text) else {
        limitations.push("Bounded line diff exceeded its time or edit-distance limit.".into());
        return Ok(unknown_dimension(name,links,number(left_text.chars().count()),number(right_text.chars().count()),limitations));
    };
    let equal=number_value(delta.get("hunks")?).unwrap_or(1)==0;
    Ok(object(vec![("dimension",Str(name.into())),("status",Str(if equal{"unchanged"}else{"changed"}.into())),
        ("left_count",number(left_text.chars().count())),("right_count",number(right_text.chars().count())),
        ("left_digest",Str(super::sha256_hex(super::canonical_json(left)?.as_bytes()))),("right_digest",Str(super::sha256_hex(super::canonical_json(right)?.as_bytes()))),
        ("text_delta",delta),("conclusion_kind",Str("derived_relationship".into())),("evidence_links",strings(links.to_vec())),("limitations",strings(limitations))]))
}

fn comparison_coordinate_context(left:&super::FunctionSnapshot,right:&super::FunctionSnapshot)->Result<&'static str,String>{
    let left_sha=left.target_identity.get("sha256").and_then(Json::text).ok();
    let right_sha=right.target_identity.get("sha256").and_then(Json::text).ok();
    if left_sha!=right_sha{return Ok("cross-artifact");}
    let architecture=left.target_identity.get("architecture").ok();
    let same_architecture=architecture.is_some_and(|value|!matches!(value,Null))
        && right.target_identity.get("architecture").ok().is_some_and(|value|super::canonical_json(value).ok()==architecture.and_then(|left|super::canonical_json(left).ok()));
    let same_mapping=left.coordinate_context.as_ref().zip(right.coordinate_context.as_ref()).is_some_and(|(a,b)|super::canonical_json(a).ok()==super::canonical_json(b).ok());
    let same_provider=super::canonical_json(&left.provider)?==super::canonical_json(&right.provider)?;
    Ok(if same_architecture&&same_mapping&&same_provider{"common"}else{"unknown"})
}

fn function_match(left:&super::FunctionSnapshot,right:&super::FunctionSnapshot,context:&str)->Result<(Json,bool),String>{
    let left_procedure=left.dossier.get("procedure")?;let right_procedure=right.dossier.get("procedure")?;
    let left_name=super::required_text(left_procedure,"name")?.to_owned();let right_name=super::required_text(right_procedure,"name")?.to_owned();
    let base=|status:&str,method:&str|object(vec![("status",Str(status.into())),("method",Str(method.into())),("left_name",Str(left_name.clone())),("right_name",Str(right_name.clone()))]);
    if context=="common"{
        if let (Ok(a),Ok(b))=(super::canonical_address(&left.address),super::canonical_address(&right.address)){
            if a==b{return Ok((object(vec![("status",Str("matched".into())),("method",Str("same-entry".into())),("entry_address",Str(a)),("left_name",Str(left_name)),("right_name",Str(right_name))]),true));}
            return Ok((base("mismatched","explicit"),false));
        }
    }
    if left.evidence_id==right.evidence_id{return Ok((base("matched","same-evidence"),true));}
    if context=="common"{return Ok((base("ambiguous","explicit"),false));}
    let stable=stable_native_symbol(left_procedure)&&stable_native_symbol(right_procedure);
    if stable&&left_name==right_name{return Ok((base("matched","symbol"),false));}
    Ok((base(if stable&&context=="cross-artifact"{"mismatched"}else{"ambiguous"},"explicit"),false))
}

fn stable_native_symbol(procedure:&Json)->bool{
    let name=procedure.get("name").and_then(Json::text).unwrap_or("");
    procedure.get("symbol").ok().is_some_and(|symbol|{
        name.len()>0 && !matches!(symbol.get("dynamic"),Ok(Bool(true)))
            && symbol.get("source").and_then(Json::text).ok().is_some_and(|source|source!="default")
    })
}

fn identity_projection(dossier:&Json)->Result<Json,String>{
    let procedure=dossier.get("procedure")?;
    let mut locals=procedure.get("locals")?.array()?.iter().filter_map(|local|local.get("description").and_then(Json::text).ok().map(str::to_owned)).collect::<Vec<_>>();
    locals.sort();
    Ok(object(vec![("name",procedure.get("name")?.clone()),("signature",procedure.get("signature")?.clone()),("locals",strings(locals))]))
}

fn joined_text(value:&Json)->Result<Json,String>{
    Ok(Str(value.array()?.iter().map(|item|item.text().unwrap_or("")).collect::<Vec<_>>().join("\n")))
}

fn parse_coordinate(value:&str)->Option<(String,u128)>{
    let canonical=super::canonical_address(value).ok()?;
    let (space,coordinate)=canonical.rsplit_once(':').unwrap_or(("",canonical.as_str()));
    let value=coordinate.strip_prefix("0x")?;
    Some((space.to_owned(),u128::from_str_radix(value,16).ok()?))
}

fn relative_address(value:&str,base:&str)->Option<String>{
    let (space,offset)=parse_coordinate(value)?;let (base_space,base_offset)=parse_coordinate(base)?;
    if space!=base_space||offset<base_offset{return None;}
    Some((offset-base_offset).to_string())
}

fn comment_projection(dossier:&Json)->Result<Option<Json>,String>{
    let base=super::required_text(dossier.get("procedure")?,"address")?;
    let mut values=Vec::new();
    for comment in dossier.get("comments")?.array()?{
        let Some(offset)=comment.get("address").and_then(Json::text).ok().and_then(|address|relative_address(address,base)) else{return Ok(None)};
        values.push(object(vec![("offset",Str(offset)),("kind",comment.get("kind")?.clone()),("text",comment.get("text")?.clone())]));
    }
    sort_json(&mut values)?;Ok(Some(Arr(values)))
}

fn strings_names_projection(dossier:&Json)->Result<Option<(Json,usize)>,String>{
    let base=super::required_text(dossier.get("procedure")?,"address")?;
    let mut referenced_strings=Vec::new();
    for row in dossier.get("referenced_strings")?.array()?{
        let Some(offset)=row.get("source_address").and_then(Json::text).ok().and_then(|address|relative_address(address,base)) else{return Ok(None)};
        let decoding=row.get("decoding").ok();
        let content=if decoding.is_some(){Null}else{row.get("value")?.clone()};
        let reason=decoding.and_then(|value|value.get("reason").ok()).cloned().unwrap_or(Null);
        let metadata=match row.get("string"){
            Ok(value)=>object(vec![("encoding",value.get("encoding")?.clone()),("termination",value.get("termination")?.clone()),("byte_length",value.get("byte_length")?.clone())]),
            Err(_)=>Null,
        };
        referenced_strings.push(object(vec![("source_offset",Str(offset)),("content",content),("decoding_reason",reason),("metadata",metadata)]));
    }
    let mut names=Vec::new();
    for row in dossier.get("referenced_names")?.array()?{
        let Some(offset)=row.get("source_address").and_then(Json::text).ok().and_then(|address|relative_address(address,base)) else{return Ok(None)};
        names.push(object(vec![("kind",Str("name".into())),("source_offset",Str(offset)),("value",row.get("value")?.clone())]));
    }
    if let Ok(literals)=dossier.get("swift_string_literals").and_then(Json::array){
        for row in literals{
            let Some(offset)=row.get("source_address").and_then(Json::text).ok().and_then(|address|relative_address(address,base)) else{return Ok(None)};
            names.push(object(vec![("kind",Str("swift_string".into())),("source_offset",Str(offset)),("value",row.get("value")?.clone()),("representation",row.get("representation")?.clone()),("registers",row.get("registers")?.clone())]));
        }
    }
    sort_json(&mut referenced_strings)?;sort_json(&mut names)?;
    let count=referenced_strings.len()+names.len();
    Ok(Some((object(vec![("referenced_strings",Arr(referenced_strings)),("names_and_literals",Arr(names))]),count)))
}

fn sort_json(values:&mut Vec<Json>)->Result<(),String>{
    let mut keyed=values.iter().map(|value|Ok((super::canonical_json(value)?,value.clone()))).collect::<Result<Vec<_>,String>>()?;
    keyed.sort_by(|a,b|a.0.cmp(&b.0));
    *values=keyed.into_iter().map(|(_,value)|value).collect();Ok(())
}

fn apply_facet_limitations(dimension:Json,left:&Json,right:&Json,name:&str,links:&[String])->Result<Json,String>{
    let mut additional=facet_limitations(left,name,"Left")?;additional.extend(facet_limitations(right,name,"Right")?);
    if additional.is_empty(){return Ok(dimension);}
    let mut limitations=dimension.get("limitations")?.array()?.iter().filter_map(|value|value.text().ok().map(str::to_owned)).collect::<Vec<_>>();limitations.extend(additional);
    let mut output=unknown_dimension(name,links,Null,Null,limitations);
    if let Some(status)=dimension.get("discovery_status").ok().and_then(|value|value.text().ok()){if let Obj(mut fields)=output{fields.insert("discovery_status".into(),Str(status.into()));output=Obj(fields);}}
    Ok(output)
}

fn facet_limitations(dossier:&Json,name:&str,side:&str)->Result<Vec<String>,String>{
    let mut fields:Vec<(&str,usize)>=Vec::new();
    match name{
        "identity"=>{},
        "pseudocode"=>fields.push(("pseudocode",dossier.get("pseudocode")?.text()?.chars().count())),
        "assembly"=>fields.push(("assembly",dossier.get("assembly")?.array()?.len())),
        "comments"=>fields.push(("comments",dossier.get("comments")?.array()?.len())),
        "calls"=>{fields.push(("callers",dossier.get("callers")?.array()?.len()));fields.push(("callees",dossier.get("callees")?.array()?.len()));},
        "references"=>fields.push(("references",dossier.get("incoming_references")?.array()?.len()+dossier.get("outgoing_references")?.array()?.len())),
        "strings_names"=>fields.push(("strings_names",dossier.get("referenced_strings")?.array()?.len()+dossier.get("referenced_names")?.array()?.len()+dossier.get("swift_string_literals").and_then(Json::array).map_or(0,|values|values.len()))),
        "cfg"=>fields.push(("cfg",dossier.get("basic_blocks")?.array()?.len())),
        _=>{},
    }
    let availability=dossier.get("facet_availability").ok();let mut out=Vec::new();
    for (field,count) in fields{
        let declared=availability.and_then(|value|value.get(field).ok());
        if declared.is_some_and(|value|matches!(value.get("available"),Ok(Bool(false)))){
            let reason=declared.and_then(|value|value.get("reason").and_then(Json::text).ok()).unwrap_or("provider did not make this facet available");
            out.push(format!("{side}: {field}: {reason}"));
        }else if declared.is_none()&&count==0{
            out.push(format!("{side}: {field}: Provider did not declare coverage for this empty facet."));
        }
    }
    Ok(out)
}

fn with_discovery_status(value:Json,status:&str)->Json{
    let Obj(mut fields)=value else{return value};fields.insert("discovery_status".into(),Str(status.into()));Obj(fields)
}

pub(super) fn call_discovery_status(coverage:Option<&Json>)->&'static str{
    let direction_status=|direction:&str|coverage.and_then(|value|value.get("discovery").ok()).and_then(|value|value.get(direction).ok()).and_then(|value|value.get("status").and_then(Json::text).ok());
    let callers=direction_status("callers");let callees=direction_status("callees");
    if callers==Some("partial")||callees==Some("partial"){"partial"}else if callers==Some("complete")&&callees==Some("complete"){"complete"}else{"unknown"}
}

fn call_coverage_limitations(snapshot:&super::FunctionSnapshot,side:&str)->Result<(Vec<String>,Vec<String>),String>{
    let mut blockers=Vec::new();let mut diagnostics=Vec::new();let mut missing=Vec::new();
    if let Some(coverage)=snapshot.coverage.as_ref(){
        if let Some(reason)=coverage.get("reason").ok().and_then(|value|value.text().ok()){if !reason.is_empty(){blockers.push(format!("{side}: {reason}"));}}
        if let Some(rows)=coverage.get("limitations").ok().and_then(|value|value.array().ok()){for reason in rows.iter().filter_map(|row|row.text().ok()){blockers.push(format!("{side}: {reason}"));}}
        for direction in ["callers","callees"]{
            let discovery=coverage.get("discovery").ok().and_then(|value|value.get(direction).ok());
            let status=discovery.and_then(|value|value.get("status").and_then(Json::text).ok());
            if status==Some("complete"){continue;}
            if let Some(reason)=discovery.and_then(|value|value.get("reason").and_then(Json::text).ok()){
                let status=status.unwrap_or("unknown");diagnostics.push(format!("{side}: Static direct-call discovery for {direction} is {status}: {reason}"));
            }else{missing.push(direction);}
        }
    }else{missing.extend(["callers","callees"]);}
    if !missing.is_empty(){diagnostics.push(format!("{side}: Static direct-call discovery is not established for {}.",missing.join(" and ")));}
    blockers.extend(snapshot.unresolved_call_caveats.iter().map(|reason|format!("{side}: {reason}")));
    Ok((blockers,diagnostics))
}

fn relationship_facts(snapshot:&super::FunctionSnapshot,dimension:&str,context:&str)->Result<Vec<Json>,String>{
    let mut facts=Vec::new();
    if dimension=="calls"{
        for (direction,field) in [("in","callers"),("out","callees")]{
            for procedure in snapshot.dossier.get(field)?.array()?{
                let address=procedure.get("address").cloned().unwrap_or(Null);
                facts.push(object(vec![("direction",Str(direction.into())),("source",Null),("target",relationship_endpoint(Some(procedure),&address,context)),("kind",Null)]));
            }
        }
    }else{
        for (direction,field) in [("in","incoming_references"),("out","outgoing_references")]{
            for edge in snapshot.dossier.get(field)?.array()?{
                let source_address=edge.get("source_address").cloned().unwrap_or(Null);let target_address=edge.get("target_address").cloned().unwrap_or(Null);
                let source_proc=edge.get("source_procedure").ok().filter(|value|!matches!(value,Null));let target_proc=edge.get("target_procedure").ok().filter(|value|!matches!(value,Null));
                facts.push(object(vec![("direction",Str(direction.into())),("source",relationship_endpoint(source_proc,&source_address,context)),("target",relationship_endpoint(target_proc,&target_address,context)),("kind",reference_kind(edge.get("kind").ok()))]));
            }
        }
    }
    sort_json(&mut facts)?;Ok(facts)
}

fn relationship_endpoint(procedure:Option<&Json>,address:&Json,context:&str)->Json{
    if context=="common"{
        if let Some(address)=address.text().ok().and_then(|value|super::canonical_address(value).ok()){return object(vec![("kind",Str("address".into())),("address",Str(address))]);}
    }
    if context=="cross-artifact"{
        if let Some(procedure)=procedure.filter(|value|stable_native_symbol(value)){
            if let Some(name)=procedure.get("name").and_then(Json::text).ok(){return object(vec![("kind",Str("name".into())),("name",Str(name.into())),("ambiguous",Bool(false))]);}
        }
    }
    let reason=if context=="unknown"{"coordinate_context"}else if procedure.is_none(){"missing_name"}else{"symbol_origin"};
    object(vec![("kind",Str("unknown".into())),("reason",Str(reason.into())),("reported_address",address.clone()),("reported_name",procedure.and_then(|value|value.get("name").ok()).cloned().unwrap_or(Null))])
}

fn reference_kind(value:Option<&Json>)->Json{
    let Some(value)=value else{return Null};
    if !matches!(value.get("available"),Ok(Bool(true))){return Null;}
    match value{Obj(fields)=>Obj(fields.iter().filter(|(key,_)|key.as_str()!="available"&&key.as_str()!="provenance").map(|(key,value)|(key.clone(),value.clone())).collect()),_=>Null}
}

fn compare_relationships(name:&str,left:Vec<Json>,right:Vec<Json>,links:&[String],coordinate_context:&str)->Result<Json,String>{
    let unknown_identity=left.iter().chain(right.iter()).any(|fact|["source","target"].iter().any(|field|fact.get(field).ok().is_some_and(|value|value.get("kind").and_then(Json::text).ok()==Some("unknown"))));
    let ambiguous_identity=left.iter().chain(right.iter()).any(|fact|["source","target"].iter().any(|field|fact.get(field).ok().is_some_and(|value|matches!(value.get("ambiguous"),Ok(Bool(true))))));
    let unknown_kinds=name=="references"&&left.iter().chain(right.iter()).any(|fact|matches!(fact.get("kind"),Ok(Null)));
    let mut limitations=Vec::new();
    if unknown_identity&&coordinate_context!="unknown"{limitations.push(if coordinate_context=="common"{"Relationship endpoint coordinates could not be parsed, so their identity remains unknown."}else{"Unnamed relationship endpoints, generated symbols and unknown symbol origins have no stable identity outside a common executable coordinate context."}.into());}
    if coordinate_context=="unknown"&&(unknown_identity||ambiguous_identity){limitations.push("A common executable coordinate context is not established: artifact format, known architecture and provider coordinate commitments must agree.".into());}
    if ambiguous_identity{limitations.push("A relationship name cannot establish a unique comparable procedure entry, so matching names do not establish equal endpoints.".into());}
    if unknown_kinds{limitations.push("At least one provider did not expose reference kinds, so compatible endpoints do not prove equal edge semantics.".into());}
    let compatible=relationship_sets_compatible(&left,&right);
    let status=if !compatible{"changed"}else if unknown_identity||ambiguous_identity||unknown_kinds{"unknown"}else{"unchanged"};
    if !compatible{limitations.insert(0,"Known relationship facts cannot be paired without contradicting an endpoint or reference kind.".into());}
    if status=="unknown"{return Ok(unknown_dimension(name,links,number(left.len()),number(right.len()),limitations));}
    let left_count=left.len();let right_count=right.len();let left_value=Arr(left);let right_value=Arr(right);
    compare_values_dimension(name,&left_value,&right_value,(number(left_count),number(right_count)),links,limitations,false)
}

fn relationship_sets_compatible(left:&[Json],right:&[Json])->bool{
    if left.len()!=right.len(){return false;}
    let mut matched=vec![None;right.len()];
    for index in 0..left.len(){let mut seen=vec![false;right.len()];if !relationship_augment(index,left,right,&mut matched,&mut seen){return false;}}
    true
}

fn relationship_augment(index:usize,left:&[Json],right:&[Json],matched:&mut[Option<usize>],seen:&mut[bool])->bool{
    for candidate in 0..right.len(){if seen[candidate]||!relationship_facts_compatible(&left[index],&right[candidate]){continue;}seen[candidate]=true;
        if matched[candidate].is_none()||relationship_augment(matched[candidate].unwrap_or(0),left,right,matched,seen){matched[candidate]=Some(index);return true;}}
    false
}

fn relationship_facts_compatible(left:&Json,right:&Json)->bool{
    if left.get("direction").and_then(Json::text).ok()!=right.get("direction").and_then(Json::text).ok(){return false;}
    for field in ["source","target","kind"]{
        let a=left.get(field).ok().filter(|value|!matches!(value,Null));let b=right.get(field).ok().filter(|value|!matches!(value,Null));
        let a_known=a.is_some_and(|value|value.get("kind").and_then(Json::text).ok()!=Some("unknown"));
        let b_known=b.is_some_and(|value|value.get("kind").and_then(Json::text).ok()!=Some("unknown"));
        if a_known&&b_known&&super::canonical_json(a.unwrap_or(&Null)).ok()!=super::canonical_json(b.unwrap_or(&Null)).ok(){return false;}
    }
    true
}

fn function_inventory(record: &Json, observations: Option<&Json>, side: &str) -> Result<(String, String, Vec<InventoryFunction>, Vec<String>, Vec<Json>), String> {
    let evidence_id = super::required_text(record, "evidence_id")?.to_owned();
    if !super::is_prefixed_digest(&evidence_id, "ev_") { return Err(format!("{side} inventory Evidence identifier is malformed")); }
    let normalized = record.get("normalized_result")?;
    let target = record.get("subject").ok().and_then(|subject| subject.get("identity").ok());
    let digest = target.and_then(|identity| identity.get("sha256").ok()).and_then(|value| value.text().ok())
        .or_else(|| record.get("artifact_sha256").ok().and_then(|value| value.text().ok()))
        .ok_or_else(|| format!("{side} inventory does not identify its artifact digest"))?.to_owned();
    if !super::is_digest(&digest) { return Err(format!("{side} inventory artifact digest is malformed")); }
    let canonical_rows = normalized.array().is_ok();
    let rows = normalized.array().or_else(|_| normalized.get("symbols")?.array())?;
    let mut functions = Vec::new();
    for (index,row) in rows.iter().enumerate() {
        let kind = row.get("kind").and_then(Json::text).unwrap_or_else(|_| row.get("symbol").ok().and_then(|value| value.get("type").ok()).and_then(|value| value.text().ok()).unwrap_or("unknown"));
        if !canonical_rows && !matches!(kind, "function" | "func" | "procedure") { continue; }
        let address = super::required_text(row,"address")?.to_owned();
        let name = row.get("name").or_else(|_| row.get("value")).and_then(Json::text)?.to_owned();
        let size = row.get("size").ok().and_then(number_value);
        let stable_symbol = row.get("symbol").ok().and_then(|symbol| {
            let dynamic = matches!(symbol.get("dynamic"), Ok(Bool(true)));
            let source = symbol.get("source").and_then(Json::text).ok().unwrap_or("default");
            (!dynamic && source != "default").then(|| name.clone())
        });
        functions.push(InventoryFunction { source_index:index, address,name,stable_symbol,size,body_sha256:None,body_bytes:None,evidence_links:vec![evidence_id.clone()] });
    }
    let mut observation_ids = Vec::new();
    let mut byte_sources = Vec::new();
    if let Some(observations) = observations {
        for observation in observations.array()? {
            let Some(id) = observation.get("evidence_id").and_then(Json::text).ok().map(str::to_owned) else { continue };
            observation_ids.push(id.clone());
            if observation.get("operation").and_then(Json::text).ok() != Some("read_bytes") { continue; }
            let normalized = observation.get("normalized_result").ok();
            let address = normalized.and_then(|value| value.get("address").ok()).and_then(|value| value.text().ok()).unwrap_or("");
            let bytes = normalized.and_then(|value| value.get("bytes").ok()).and_then(|value| value.text().ok()).and_then(|hex| decode_hex(hex).ok());
            let Some(bytes)=bytes else {continue;};
            for function in &mut functions {
                if function.address != address { continue; }
                if function.size.is_some_and(|size| size as usize == bytes.len()) {
                    function.body_bytes=Some(bytes.len());
                    function.body_sha256=Some(super::sha256_hex(&bytes));
                    if !function.evidence_links.contains(&id) {function.evidence_links.push(id.clone());}
                    byte_sources.push(object(vec![("side",Str(side.into())),("evidence_id",Str(id.clone())),("limitations",observation.get("limitations").cloned().unwrap_or_else(|_|Arr(Vec::new())))]));
                }
            }
        }
    }
    Ok((evidence_id,digest,functions,observation_ids,byte_sources))
}

#[derive(Clone)]
struct InventoryFunction {
    source_index:usize,
    address:String,
    name:String,
    stable_symbol:Option<String>,
    size:Option<u64>,
    body_sha256:Option<String>,
    body_bytes:Option<usize>,
    evidence_links:Vec<String>,
}

fn match_native_functions(args: &Json) -> Result<Json,String> {
    let left_record=resolve_record(args.get("left")?)?;
    let right_record=resolve_record(args.get("right")?)?;
    let (left_id,left_digest,left,left_obs,left_sources)=function_inventory(&left_record,args.get("left_observations").ok(),"left")?;
    let (right_id,right_digest,right,right_obs,right_sources)=function_inventory(&right_record,args.get("right_observations").ok(),"right")?;
    let mut left_used=BTreeSet::new();let mut right_used=BTreeSet::new();let mut matches=Vec::new();
    let mut left_names=BTreeMap::<String,Vec<usize>>::new();let mut right_names=BTreeMap::<String,Vec<usize>>::new();
    for (index,function) in left.iter().enumerate(){if let Some(symbol)=&function.stable_symbol{left_names.entry(symbol.clone()).or_default().push(index);}}
    for (index,function) in right.iter().enumerate(){if let Some(symbol)=&function.stable_symbol{right_names.entry(symbol.clone()).or_default().push(index);}}
    for (name,left_indices) in &left_names {
        let Some(right_indices)=right_names.get(name) else {continue;};
        if left_indices.len()==1&&right_indices.len()==1 {
            let li=left_indices[0];let ri=right_indices[0];left_used.insert(li);right_used.insert(ri);
            matches.push(make_match("matched",Some("exact-symbol"),vec![member(&left[li],&left_id)],vec![member(&right[ri],&right_id)],"Unique exact reported symbol; this does not establish unchanged code or semantic equivalence.",None)?);
        }
    }
    let mut left_bodies=BTreeMap::<String,Vec<usize>>::new();let mut right_bodies=BTreeMap::<String,Vec<usize>>::new();
    for (index,function) in left.iter().enumerate(){if !left_used.contains(&index){if let Some(digest)=&function.body_sha256{left_bodies.entry(digest.clone()).or_default().push(index);}}}
    for (index,function) in right.iter().enumerate(){if !right_used.contains(&index){if let Some(digest)=&function.body_sha256{right_bodies.entry(digest.clone()).or_default().push(index);}}}
    for (digest,left_indices) in &left_bodies {
        let Some(right_indices)=right_bodies.get(digest)else{continue;};
        if left_indices.len()==1&&right_indices.len()==1 {
            let li=left_indices[0];let ri=right_indices[0];
            if left[li].body_bytes==right[ri].body_bytes {left_used.insert(li);right_used.insert(ri);matches.push(make_match("matched",Some("identical-bytes"),vec![member(&left[li],&left_id)],vec![member(&right[ri],&right_id)],"Unique identical observed function bytes, total size and ordered range lengths; relocations are not normalized.",None)?);}
        }
    }
    for (name,left_indices) in &left_names {
        let Some(right_indices)=right_names.get(name)else{continue;};
        let l=left_indices.iter().filter(|index|!left_used.contains(index)).copied().collect::<Vec<_>>();
        let r=right_indices.iter().filter(|index|!right_used.contains(index)).copied().collect::<Vec<_>>();
        if !l.is_empty()&&!r.is_empty() {
            for index in &l{left_used.insert(*index);}for index in &r{right_used.insert(*index);}
            matches.push(make_match("unresolved",None,l.iter().map(|index|member(&left[*index],&left_id)).collect(),r.iter().map(|index|member(&right[*index],&right_id)).collect(),"Repeated exact names/bytes, aliases or observed CFG/call/string fingerprints leave correspondence unresolved. Connected group membership does not imply pairwise equivalence. No candidate is forced into a pair.",None)?);
        }
    }
    for (digest,left_indices) in &left_bodies {
        let Some(right_indices)=right_bodies.get(digest)else{continue;};
        let l=left_indices.iter().filter(|index|!left_used.contains(index)).copied().collect::<Vec<_>>();
        let r=right_indices.iter().filter(|index|!right_used.contains(index)).copied().collect::<Vec<_>>();
        if !l.is_empty()&&!r.is_empty(){for index in &l{left_used.insert(*index);}for index in &r{right_used.insert(*index);}matches.push(make_match("unresolved",None,l.iter().map(|index|member(&left[*index],&left_id)).collect(),r.iter().map(|index|member(&right[*index],&right_id)).collect(),"Repeated exact names/bytes, aliases or observed CFG/call/string fingerprints leave correspondence unresolved. Connected group membership does not imply pairwise equivalence. No candidate is forced into a pair.",None)?);}
    }
    for (index,function) in left.iter().enumerate(){if !left_used.contains(&index){matches.push(make_match("only_left",None,vec![member(function,&left_id)],Vec::new(),"No exact correspondence in the supplied observed inventories. This is not proof of source addition/removal: renaming, inlining, stripping, byte changes or omitted functions can explain it.",None)?);}}
    for (index,function) in right.iter().enumerate(){if !right_used.contains(&index){matches.push(make_match("only_right",None,Vec::new(),vec![member(function,&right_id)],"No exact correspondence in the supplied observed inventories. This is not proof of source addition/removal: renaming, inlining, stripping, byte changes or omitted functions can explain it.",None)?);}}
    let mut summary=(0usize,0usize,0usize,0usize);
    for item in &matches{match item.get("state").and_then(Json::text)?{"matched"=>summary.0+=1,"only_left"=>summary.1+=1,"only_right"=>summary.2+=1,_=>summary.3+=1}}
    let byte_sources=left_sources.into_iter().chain(right_sources).collect::<Vec<_>>();
    let partial=summary.1+summary.2+summary.3>0;
    let mut limitations=vec![
        "Coverage is restricted to the supplied provider-observed inventories; missing/truncated inventory facts never prove absence from either binary.".into(),
        "Only unique exact symbols and bytes are paired. Compatible observed CFG/call/string fingerprints propose unresolved candidates, never identity or equivalence. Missing structural coverage stays unknown.".into(),
        "Name or byte correspondence is not behavioral equivalence; use analyze_function for selected pairs, then compare_functions. Existing dossier pairs include directly usable retained-reference inputs.".into(),
    ];
    if left_digest.is_empty()||right_digest.is_empty(){limitations.push("Input artifact identity is incomplete.".into());}
    let mut report_fields=vec![
        ("left",object(vec![("evidence_id",Str(left_id.clone())),("sha256",Str(left_digest.clone())),("functions",number(left.len()))])),
        ("right",object(vec![("evidence_id",Str(right_id.clone())),("sha256",Str(right_digest.clone())),("functions",number(right.len()))])),
        ("scope",Str("provider-observed-inputs".into())),
        ("source_coverage",object(vec![
            ("status",Str(if partial{"partial"}else{"complete-within-inputs"}.into())),
            ("left_inventory_completeness",Str("unknown".into())),("right_inventory_completeness",Str("unknown".into())),
            ("left_byte_fingerprints",number(left.iter().filter(|function|function.body_sha256.is_some()).count())),
            ("right_byte_fingerprints",number(right.iter().filter(|function|function.body_sha256.is_some()).count())),
            ("left_structural_candidates",number(0)),("right_structural_candidates",number(0)),
        ])),
        ("summary",object(vec![("matched",number(summary.0)),("only_left",number(summary.1)),("only_right",number(summary.2)),("unresolved",number(summary.3))])),
        ("byte_sources_count",number(byte_sources.len())),("byte_sources",Arr(byte_sources)),
        ("matches",Arr(matches)),("limitations",strings(limitations.clone())),
    ];
    let payload=object(std::mem::take(&mut report_fields));
    let parameters = object(vec![
        ("left_evidence_id", Str(left_id.clone())),
        ("right_evidence_id", Str(right_id.clone())),
        ("left_observation_ids", strings(left_obs)),
        ("right_observation_ids", strings(right_obs)),
        ("algorithm", Str("exact-symbol-body-bytes-and-structural-candidates-v1".into())),
    ]);
    derived_evidence("match_native_functions","rea.native-function-matching",&parameters,payload,vec![left_id,right_id],limitations)
}

fn member(function:&InventoryFunction,inventory_id:&str)->Json {
    let mut limitations = Vec::new();
    if function.body_sha256.is_none() {
        limitations.push("No complete unambiguous bytes for the observed function body.".into());
    }
    if function.stable_symbol.is_none() {
        limitations.push("Symbol origin unavailable; exact-name matching is unavailable. Independent complete body bytes remain eligible.".into());
    }
    object(vec![
        ("function_id",Str(format!("{inventory_id}/{}",function.source_index))),
        ("inventory_evidence_id",Str(inventory_id.into())),("source_index",number(function.source_index)),
        ("address",Str(function.address.clone())),("name",Str(function.name.clone())),
        ("body_sha256",function.body_sha256.clone().map(Str).unwrap_or(Null)),
        ("structural_candidate_sha256",Null),("body_bytes",function.body_bytes.map(number).unwrap_or(Null)),
        ("dossier_evidence_id",Null),("evidence_links",strings(unique(function.evidence_links.clone()))),("limitations",strings(limitations)),
    ])
}

fn make_match(state:&str,basis:Option<&str>,left:Vec<Json>,right:Vec<Json>,reason:&str,compare:Option<Json>)->Result<Json,String>{
    let state_value=Str(state.into());let basis_value=basis.map(|value|Str(value.into())).unwrap_or(Null);
    let left_ids=left.iter().filter_map(|item|item.get("function_id").and_then(Json::text).ok().map(str::to_owned)).collect::<Vec<_>>();
    let right_ids=right.iter().filter_map(|item|item.get("function_id").and_then(Json::text).ok().map(str::to_owned)).collect::<Vec<_>>();
    let identity=object(vec![("state",state_value.clone()),("basis",basis_value.clone()),("left",strings(left_ids)),("right",strings(right_ids))]);
    let id=format!("match_{}",super::sha256_hex(super::canonical_json(&identity)?.as_bytes()));
    Ok(object(vec![("match_id",Str(id)),("state",state_value),("basis",basis_value),("left",Arr(left)),("right",Arr(right)),("reason",Str(reason.into())),("compare_functions_input",compare.unwrap_or(Null))]))
}

fn derived_evidence(operation:&str,predicate:&str,parameters:&Json,payload:Json,links:Vec<String>,limitations:Vec<String>)->Result<Json,String>{
    let links=unique(links);
    let identity=object(vec![("kind",Str("unknown".into())),("reason",Str("derived-from-linked-evidence".into()))]);
    let subject=object(vec![("identity",identity.clone()),("name",Null),("local_path",Null)]);
    let provider=object(vec![("id",Str("rea-function-comparison".into())),("name",Str("REA function comparison".into())),("version",Str("1".into()))]);
    let profile=if operation=="compare_functions"{object(vec![
        ("provider",provider.clone()),
        ("parameters",object(vec![("workflow_revision",number(2))])),
        ("digest",Str("1c9b9fe53a67fdd8301180b524acfbcb22e0c212c646d42e90a0a147e1334b24".into())),
    ])}else{Null};
    let coverage=Null;
    let locations=Arr(Vec::new());
    let semantic=object(vec![
        ("subject",identity),("provider",provider.clone()),("analysis_profile",profile.clone()),("predicate_type",Str(predicate.into())),("operation",Str(operation.into())),
        ("parameters",parameters.clone()),("raw_result",Null),("normalized_result",payload.clone()),("confidence",Str("derived".into())),
        ("authority",Str("analyst-inference".into())),("environment",Null),("limitations",strings(limitations.clone())),
        ("relationship_coverage",coverage.clone()),("locations",locations.clone()),("evidence_links",strings(links.clone())),
    ]);
    let evidence_id=format!("ev_{}",super::sha256_hex(super::canonical_json(&semantic)?.as_bytes()));
    Ok(object(vec![
        ("evidence_id",Str(evidence_id)),("evidence_format",Num("2".into())),("subject",subject),("provider",provider),("analysis_profile",profile),
        ("predicate_type",Str(predicate.into())),("operation",Str(operation.into())),("parameters",parameters.clone()),("raw_result",Null),
        ("normalized_result",payload),("confidence",Str("derived".into())),("authority",Str("analyst-inference".into())),("environment",Null),
        ("limitations",strings(limitations)),("relationship_coverage",coverage),("locations",locations),("evidence_links",strings(links)),
    ]))
}

fn resolve_record(value:&Json)->Result<Json,String>{
    if value.get("kind").and_then(Json::text).ok()==Some("retained-evidence") {
        let id=super::required_text(value,"evidence_id")?;
        if !super::is_prefixed_digest(id,"ev_"){return Err("retained Evidence identifier is malformed".into());}
        return super::analysis::retained_evidence(id);
    }
    Ok(value.clone())
}

fn combine_fields(value:&Json,fields:&[&str])->Result<Json,String>{
    let mut output=Vec::new();
    for field in fields { output.extend(value.get(field)?.array()?.iter().cloned()); }
    Ok(Arr(output))
}

pub(super) fn cfg_topology(rows:&[Json])->Option<Json>{
    let mut parsed=Vec::new();let mut space:Option<String>=None;
    for row in rows{
        let (start_space,start)=parse_coordinate(row.get("start").and_then(Json::text).ok()?)?;
        let (end_space,end)=parse_coordinate(row.get("end").and_then(Json::text).ok()?)?;
        if start_space!=end_space||space.as_ref().is_some_and(|value|value!=&start_space)||end<=start{return None;}
        space=Some(start_space);parsed.push((row,start,end));
    }
    parsed.sort_by_key(|(_,start,_)|*start);
    if parsed.windows(2).any(|pair|pair[0].1==pair[1].1){return None;}
    let indices=parsed.iter().enumerate().map(|(index,(_,start,_))|(*start,index)).collect::<BTreeMap<_,_>>();
    let mut normalized=Vec::new();
    for (row,start,end) in parsed{
        let mut successors=Vec::new();
        for value in row.get("successors").and_then(Json::array).ok()?{
            let (_,address)=parse_coordinate(value.text().ok()?)?;successors.push(*indices.get(&address)?);
        }
        successors.sort();
        normalized.push(object(vec![("size",Str((end-start).to_string())),("successors",Arr(successors.into_iter().map(number).collect()))]));
    }
    Some(Arr(normalized))
}

fn line_delta(left:&str,right:&str)->Option<Json>{
    let a=left.lines().collect::<Vec<_>>();let b=right.lines().collect::<Vec<_>>();
    if a.len().saturating_mul(b.len())>10_000_000{return None;}
    let width=b.len()+1;let mut lcs=vec![0usize;(a.len()+1)*width];
    for i in (0..a.len()).rev(){for j in (0..b.len()).rev(){lcs[i*width+j]=if a[i]==b[j]{1+lcs[(i+1)*width+j+1]}else{lcs[(i+1)*width+j].max(lcs[i*width+j+1])};}}
    let (mut i,mut j)=(0usize,0usize);let (mut added,mut removed,mut hunks)=(0usize,0usize,0usize);let mut previous='=';
    while i<a.len()||j<b.len(){
        let operation=if i<a.len()&&j<b.len()&&a[i]==b[j]{'='}else if i<a.len()&&(j==b.len()||lcs[(i+1)*width+j]>=lcs[i*width+j+1]){'-'}else{'+'};
        if operation=='+'{added+=1;}else if operation=='-'{removed+=1;}
        if operation!='='&&operation!=previous{hunks+=1;}
        previous=operation;
        if operation=='='{i+=1;j+=1;}else if operation=='-'{i+=1;}else{j+=1;}
    }
    Some(object(vec![("added_lines",number(added)),("removed_lines",number(removed)),("hunks",number(hunks))]))
}
fn number_value(value:&Json)->Option<u64>{match value{Num(raw)=>raw.parse().ok(),_=>None}}
fn decode_hex(text:&str)->Result<Vec<u8>,String>{if text.len()%2!=0{return Err("odd byte string".into());}let mut out=Vec::with_capacity(text.len()/2);for index in (0..text.len()).step_by(2){out.push(u8::from_str_radix(&text[index..index+2],16).map_err(|_|"invalid byte string")?);}Ok(out)}
fn unique(mut values:Vec<String>)->Vec<String>{values.sort();values.dedup();values}
fn object(fields:Vec<(&str,Json)>)->Json{Obj(fields.into_iter().map(|(key,value)|(key.into(),value)).collect())}
fn number(value:usize)->Json{Num(value.to_string())}
fn strings(values:Vec<String>)->Json{Arr(values.into_iter().map(Str).collect())}
