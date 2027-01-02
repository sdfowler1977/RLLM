use super::*;
use super::evidence as ev;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const WEIGHTS: &[(&str, u64)] = &[("exact-source-digest",100),("source-map-original-path",70),("current-path-exact",60),("current-path-suffix",40),("unicode-equivalent-path",20),("basename-match",20),("language-extension",5)];
const RELEVANT: &[&str] = &["artifact","javascript-asset","javascript-module","source-module"];

#[derive(Clone)] struct SourceFile { path:String, sha:Option<String>, language:Option<String>, limitations:Vec<String> }
#[derive(Clone)] struct CurrentNode { id:String, kind:String, file_occurrence:Option<Json>, representation_node_ids:Vec<String>, paths:Vec<PathFact>, digests:BTreeSet<String> }
#[derive(Clone)] struct PathFact { value:String, source_map:bool, allow_suffix:bool }
#[derive(Clone)] struct Candidate { node:CurrentNode, score:u64, confidence:String, signals:Vec<Json> }

pub fn call(args:&Json)->Result<Json>{
    let reference=resolve_reference(args.get("reference")?)?;
    let application=ev::resolve(args.get("application")?)?;
    if application.operation!="analyze_javascript_application"||application.predicate!="rea.javascript-application-analysis"{return Err("application must be analyze_javascript_application Evidence".into());}
    let graph=application.result.get("graph").map_err(|_|"JavaScript application Evidence has no application graph")?;
    let graph_id=ev::text(graph,"graph_id").ok_or("JavaScript application graph has no graph_id")?;
    let root_sha=ev::text(&application.result,"root_artifact_sha256").ok_or("JavaScript application Evidence has no root artifact digest")?;
    let nodes=ev::array(graph,"nodes").ok_or("JavaScript application graph nodes must be an array")?;
    let sources=reference_files(&reference);
    let retained_application_nodes=nodes.iter().filter(|node|RELEVANT.contains(&ev::text(node,"kind").unwrap_or(""))).count();
    let current=group_current_nodes(nodes.iter().filter(|node|RELEVANT.contains(&ev::text(node,"kind").unwrap_or(""))).map(project_node).collect());
    let (mappings,candidate_evaluations)=compare_mappings(&reference,&sources,&current,graph_id);
    let mapped=mappings.iter().flat_map(|item|{let mut ids=ev::array(item,"current_node_ids").unwrap_or(&[]).iter().filter_map(|value|value.text().ok().map(str::to_owned)).collect::<Vec<_>>();for candidate in ev::array(item,"candidates").unwrap_or(&[]){if ev::array(item,"current_node_ids").unwrap_or(&[]).iter().any(|id|id.text().ok()==ev::text(candidate,"current_node_id")){ids.extend(ev::array(candidate,"representation_node_ids").unwrap_or(&[]).iter().filter_map(|id|id.text().ok().map(str::to_owned)));}}ids}).collect::<BTreeSet<_>>();
    let unmapped=current.iter().filter(|node|!mapped.contains(&node.id)).map(|node|s(&node.id)).collect::<Vec<_>>();
    let mut counts=BTreeMap::new();for status in ["unchanged","modified","removed","split","merged","duplicated","unknown"]{counts.insert(status,mappings.iter().filter(|item|ev::text(item,"status")==Some(status)).count());}
    let graph_coverage=ev::get(graph,"coverage");let graph_status=ev::text(graph_coverage,"status").unwrap_or("unknown");let ref_status=ev::text(&reference,"inventory_state").unwrap_or("unknown");let coverage_status=if ref_status=="complete"&&graph_status=="complete"{"complete-within-inputs"}else if ref_status=="unknown"||graph_status=="unknown"||graph_status=="unavailable"{"unknown"}else{"partial"};
    let limitations=unique_texts([
        vec!["Static digest and location signals do not establish runtime behavior, semantic equivalence, or absence of dynamically generated modules.".to_owned()],
        ev::array(&reference,"limitations").unwrap_or(&[]).iter().filter_map(|item|item.text().ok().map(str::to_owned)).collect(),
        ev::array(graph,"limitations").unwrap_or(&[]).iter().filter_map(|item|item.text().ok().map(str::to_owned)).collect(),
        if ref_status!="complete"{vec![format!("Historical source inventory is {ref_status}; unmatched files remain unknown.")]}else{Vec::new()},
        if graph_status!="complete"{vec![format!("Application graph coverage is {graph_status}; unmatched files remain unknown.")]}else{Vec::new()},
    ].concat());
    let semantic=obj(vec![
        ("reference",obj(vec![("root_sha256",ev::get(&reference,"root_sha256").clone()),("inventory_state",ev::get(&reference,"inventory_state").clone())])),
        ("application",obj(vec![("evidence_id",s(&application.id)),("graph_id",s(graph_id)),("root_artifact_sha256",s(root_sha))])),
        ("scoring",obj(vec![("algorithm",s("rea-source-to-bundle-signals")),("minimum_candidate_score",Num("20".into())),("weights",Arr(WEIGHTS.iter().map(|(name,weight)|obj(vec![("signal",s(name)),("weight",Num(weight.to_string()))])).collect()))])),
        ("summary",obj(counts.iter().map(|(name,count)|(*name,Num(count.to_string()))).collect())),
        ("items",Arr(mappings.clone())),("unmapped_current_node_ids",Arr(unmapped)),
        ("coverage",obj(vec![("status",s(coverage_status)),("reference_inventory_state",s(ref_status)),("application_graph_status",s(graph_status)),("retained_source_files",Num(sources.len().to_string())),("retained_application_nodes",Num(retained_application_nodes.to_string())),("candidate_evaluations",Num(candidate_evaluations.to_string()))])),
        ("evidence_links",Arr(vec![s(&application.id)])),("limitations",Arr(limitations.iter().map(|value|s(value)).collect())),
    ]);
    let comparison_id=format!("stbc_{}",ev::digest_json(&semantic));
    let mut result=match semantic{Obj(fields)=>fields,_=>unreachable!()};result.insert("comparison_id".into(),s(&comparison_id));let result=Obj(result);
    let evidence=ev::make_evidence("rea.source-to-bundle-comparison","compare_source_to_bundle","rea-javascript-application-workflows","REA JavaScript application workflows","1",obj(vec![("reference_root_sha256",ev::get(&reference,"root_sha256").clone()),("application_evidence_id",s(&application.id))]),result.clone(),limitations.clone(),vec![application.id.clone()]);
    Ok(seal_inferred(evidence))
}

fn seal_inferred(evidence:Json)->Json{
    let mut fields=match evidence{Obj(fields)=>fields,other=>return other};
    fields.insert("confidence".into(),s("inferred"));
    let evidence=Obj(fields);
    let semantic=obj(vec![
        ("subject",ev::get(ev::get(&evidence,"subject"),"identity").clone()),
        ("provider",ev::get(&evidence,"provider").clone()),
        ("analysis_profile",ev::get(&evidence,"analysis_profile").clone()),
        ("predicate_type",ev::get(&evidence,"predicate_type").clone()),
        ("operation",ev::get(&evidence,"operation").clone()),
        ("parameters",ev::get(&evidence,"parameters").clone()),
        ("raw_result",ev::get(&evidence,"raw_result").clone()),
        ("normalized_result",ev::get(&evidence,"normalized_result").clone()),
        ("confidence",s("inferred")),
        ("authority",ev::get(&evidence,"authority").clone()),
        ("environment",ev::get(&evidence,"environment").clone()),
        ("limitations",ev::get(&evidence,"limitations").clone()),
        ("relationship_coverage",ev::get(&evidence,"relationship_coverage").clone()),
        ("locations",ev::get(&evidence,"locations").clone()),
        ("evidence_links",ev::get(&evidence,"evidence_links").clone()),
    ]);
    let id=format!("ev_{}",ev::digest_json(&semantic));
    let mut fields=match evidence{Obj(fields)=>fields,other=>return other};
    fields.insert("evidence_id".into(),s(&id));
    Obj(fields)
}

fn resolve_reference(value:&Json)->Result<Json>{
    if ev::has(value,"schema"){return validate_reference(value.clone());}
    if ev::text(value,"kind")!=Some("file"){return Err("reference must be a HistoricalSourceGraph or a file reference".into());}
    let path=value.get("path")?.text()?;if path.is_empty()||path.contains('\0')||!Path::new(path).is_absolute(){return Err("reference.path must be an absolute path".into());}
    let metadata=fs::symlink_metadata(path).map_err(|error|format!("{path}: {error}"))?;if metadata.file_type().is_symlink()||!metadata.is_file(){return Err(format!("Selected reference is not a regular file: {path}"));}
    let text=fs::read_to_string(path).map_err(|error|format!("{path}: {error}"))?;let parsed=crate::parse(&text).map_err(|error|format!("Historical source graph is not valid JSON: {error}"))?;validate_reference(parsed)
}

fn validate_reference(value:Json)->Result<Json>{
    if ev::text(&value,"schema")!=Some("HistoricalSourceGraph")||ev::text(&value,"authority")!=Some("historical-reference")||ev::text(&value,"root_alias")!=Some("$REFERENCE_ROOT"){return Err("Historical source graph does not match its schema".into());}
    let entries=ev::array(&value,"entries").ok_or("Historical source graph entries must be an array")?;let exclusions=ev::array(&value,"exclusions").ok_or("Historical source graph exclusions must be an array")?;
    let mut commitment_entries=Vec::new();for entry in entries{let kind=ev::text(entry,"kind").ok_or("Historical source entry kind is missing")?;let mut fields=vec![("kind",s(kind)),("path",ev::get(entry,"path").clone())];match kind{"file"=>{for key in ["sha256","size","content_state"]{fields.push((key,ev::get(entry,key).clone()));}},"directory"=>fields.push(("tree_state",ev::get(entry,"tree_state").clone())),"symlink"=>{fields.push(("target",ev::get(entry,"target").clone()));fields.push(("target_state",ev::get(entry,"target_state").clone()));},"unknown"=>{},_=>return Err("Historical source entry kind is invalid".into())}commitment_entries.push(obj(fields));}
    let expected=ev::digest_json(&obj(vec![("entries",Arr(commitment_entries)),("exclusions",Arr(exclusions.to_vec()))]));if ev::text(&value,"root_sha256")!=Some(expected.as_str()){return Err("Historical source root commitment does not match entries".into());}
    Ok(value)
}

fn reference_files(reference:&Json)->Vec<SourceFile>{ev::array(reference,"entries").unwrap_or(&[]).iter().filter(|entry|ev::text(entry,"kind")==Some("file")&&ev::array(entry,"classifications").unwrap_or(&[]).iter().any(|kind|kind.text().ok()==Some("source"))).map(|entry|SourceFile{path:ev::text(entry,"path").unwrap_or("").to_owned(),sha:ev::text(entry,"sha256").map(str::to_owned),language:ev::text(entry,"language").map(str::to_owned),limitations:ev::array(entry,"limitations").unwrap_or(&[]).iter().filter_map(|item|item.text().ok().map(str::to_owned)).collect()}).collect()}

fn project_node(node:&Json)->CurrentNode{
    let mut paths=Vec::new();let mut digests=BTreeSet::new();let mut file_occurrence=None;let identity=ev::get(node,"identity");match ev::text(identity,"strategy"){Some("content-digest")=>{if let Some(sha)=ev::text(identity,"sha256"){digests.insert(sha.to_owned());}},Some("source-map-original")=>{if let Some(sha)=ev::text(identity,"source_sha256"){digests.insert(sha.to_owned());}},Some("canonical-path")=>{if let Some(path)=ev::text(identity,"path"){push_path(&mut paths,path,false);}},_=>{}}
    for observation in ev::array(node,"observations").unwrap_or(&[]){let props=ev::get(observation,"properties");if let Some(sha)=ev::text(props,"source_sha256"){if ev::is_digest(sha){digests.insert(sha.to_owned());}}
        for key in ["path","source","original_source","module_path","resolved_path","declared_path"]{if let Some(path)=ev::text(props,key){if key=="declared_path"&&ev::text(props,"resolved_path").is_some(){continue;}let reference=matches!(key,"source"|"original_source"|"declared_path");if let Some(path)=normalize_path(path,reference){paths.push(PathFact{value:path,source_map:false,allow_suffix:true});}}}
        let resolution=ev::get(ev::get(observation,"source_map_reference"),"resolution");if let Some(path)=ev::text(resolution,"path"){paths.push(PathFact{value:path.to_owned(),source_map:true,allow_suffix:ev::text(resolution,"kind")==Some("suffix")});}
        if let Obj(occurrence)=ev::get(props,"file_occurrence"){let occurrence=Obj(occurrence.clone());if file_occurrence.is_none(){file_occurrence=Some(occurrence.clone());}if let Some(path)=ev::text(&occurrence,"path"){push_path(&mut paths,path,false);}if let Some(sha)=ev::text(&occurrence,"sha256"){digests.insert(sha.to_owned());}}
    }
    paths.sort_by(|a,b|a.value.cmp(&b.value).then(a.source_map.cmp(&b.source_map)));paths.dedup_by(|a,b|a.value==b.value&&a.source_map==b.source_map&&a.allow_suffix==b.allow_suffix);
    let id=ev::text(node,"node_id").unwrap_or("").to_owned();CurrentNode{id:id.clone(),kind:ev::text(node,"kind").unwrap_or("unknown").to_owned(),file_occurrence,representation_node_ids:vec![id],paths,digests}
}

fn group_current_nodes(mut nodes:Vec<CurrentNode>)->Vec<CurrentNode>{
    nodes.sort_by(|left,right| left.id.cmp(&right.id));
    let mut grouped:BTreeMap<String,CurrentNode>=BTreeMap::new();
    for node in nodes{
        let key=node.file_occurrence.as_ref().map(|occurrence|format!("occurrence:{}",ev::digest_json(occurrence))).unwrap_or_else(||format!("node:{}",node.id));
        if let Some(existing)=grouped.get_mut(&key){
            existing.representation_node_ids.extend(node.representation_node_ids);
            existing.paths.extend(node.paths);
            existing.digests.extend(node.digests);
            if existing.file_occurrence.is_none(){existing.file_occurrence=node.file_occurrence;}
        }else{grouped.insert(key,node);}
    }
    let mut result=grouped.into_values().collect::<Vec<_>>();
    for node in &mut result{node.representation_node_ids.sort();node.representation_node_ids.dedup();node.paths.sort_by(|a,b|a.value.cmp(&b.value).then(a.source_map.cmp(&b.source_map)));node.paths.dedup_by(|a,b|a.value==b.value&&a.source_map==b.source_map&&a.allow_suffix==b.allow_suffix);}
    result.sort_by(|a,b|a.id.cmp(&b.id));result
}

fn push_path(paths:&mut Vec<PathFact>,path:&str,source_map:bool){if let Some(path)=normalize_path(path,false){paths.push(PathFact{value:path,source_map,allow_suffix:true});}}
fn normalize_path(raw:&str,reference:bool)->Option<String>{let raw=if reference&&raw.contains("://"){raw.split(['?','#']).next().unwrap_or("").split_once("://")?.1}else{raw};let portable=raw.replace('\\',"/");let mut parts=Vec::new();for part in portable.split('/'){match part{""|"."=>{},".."=>{if parts.pop().is_none(){return None;}},other=>parts.push(other)}}if parts.is_empty(){None}else{Some(parts.join("/"))}}

fn compare_mappings(reference:&Json,sources:&[SourceFile],current:&[CurrentNode],graph_id:&str)->(Vec<Json>,usize){
    let absence_complete=ev::text(reference,"inventory_state")==Some("complete");let mut items=Vec::new();let mut evaluations=0;
    for source in sources{let mut candidates=current.iter().filter_map(|node|score_candidate(source,node)).collect::<Vec<_>>();evaluations+=candidates.len();candidates.sort_by(|a,b|b.score.cmp(&a.score).then(a.node.id.cmp(&b.node.id)));
        let exact=candidates.iter().filter(|candidate|candidate.signals.iter().any(|sig|ev::text(sig,"kind")==Some("exact-source-digest"))).collect::<Vec<_>>();
        let (status,confidence,current_ids,extra_limitations)=if exact.len()==1{("unchanged","exact",vec![exact[0].node.id.clone()],vec!["Exact byte identity does not establish equivalent load context or runtime behavior.".to_owned()])}else if exact.len()>1{("duplicated","exact",exact.iter().map(|item|item.node.id.clone()).collect::<Vec<_>>(),vec!["The same historical source digest occurs in multiple current source occurrences.".to_owned()])}else{
            let path_candidates=candidates.iter().filter(|candidate|candidate.signals.iter().any(|sig|matches!(ev::text(sig,"kind"),Some("source-map-original-path"|"current-path-exact"|"current-path-suffix")))).collect::<Vec<_>>();let top=path_candidates.first().map(|item|item.score);let top_paths=path_candidates.iter().filter(|item|Some(item.score)==top).collect::<Vec<_>>();
            if top_paths.len()==1{let candidate=top_paths[0];if source.sha.is_some()&&!candidate.node.digests.is_empty(){("modified",if candidate.confidence=="high"{"high"}else{"medium"},vec![candidate.node.id.clone()],vec!["Location evidence links the source to the current node, but their source digests differ.".to_owned()])}else{("unknown","unknown",vec![candidate.node.id.clone()],vec!["Location evidence links the source to the current node, but comparable source digests are unavailable.".to_owned()])}}
            else if top_paths.len()>1{("split","medium",top_paths.iter().map(|item|item.node.id.clone()).collect::<Vec<_>>(),vec!["Multiple equally scored current source occurrences retain the historical source path; this is a static split inference, not runtime proof.".to_owned()])}
            else if !candidates.is_empty(){("unknown","unknown",Vec::new(),vec!["Only weak basename or extension signals were available; no mapping was forced.".to_owned()])}
            else if absence_complete{("removed","high",Vec::new(),vec!["No retained current node matched exact digest or path signals within complete static inventories.".to_owned()])}
            else{("unknown","unknown",Vec::new(),vec!["No candidate was observed, but incomplete input or graph coverage prevents a removal claim.".to_owned()])}
        };
        let candidate_values=candidates.iter().map(candidate_json).collect::<Vec<_>>();let mut limitations=source.limitations.clone();limitations.extend(extra_limitations);limitations=ev::unique_strings(limitations);
        let semantic=obj(vec![("source_path",s(&source.path)),("source_sha256",source.sha.as_deref().map(s).unwrap_or(Null)),("source_language",source.language.as_deref().map(s).unwrap_or(Null)),("status",s(status)),("confidence",s(confidence)),("current_node_ids",Arr(current_ids.iter().map(|id|s(id)).collect())),("candidates",Arr(candidate_values.clone())),("limitations",Arr(limitations.iter().map(|item|s(item)).collect()))]);
        let mut mapping_fields=match semantic.clone(){Obj(fields)=>fields,_=>unreachable!()};mapping_fields.insert("reference_root_sha256".into(),ev::get(reference,"root_sha256").clone());mapping_fields.insert("application_graph_id".into(),s(graph_id));let mapping_id=format!("stbc_item_{}",ev::digest_json(&Obj(mapping_fields)));items.push(obj(vec![("mapping_id",s(&mapping_id)),("source_path",s(&source.path)),("source_sha256",source.sha.as_deref().map(s).unwrap_or(Null)),("source_language",source.language.as_deref().map(s).unwrap_or(Null)),("status",s(status)),("confidence",s(confidence)),("current_node_ids",Arr(current_ids.iter().map(|id|s(id)).collect())),("candidates",Arr(candidate_values)),("limitations",Arr(limitations.iter().map(|item|s(item)).collect()))]));
    }
    (items,evaluations)
}

fn score_candidate(source:&SourceFile,node:&CurrentNode)->Option<Candidate>{let mut signals=Vec::new();if source.sha.as_ref().is_some_and(|sha|node.digests.contains(sha)){signals.push(signal("exact-source-digest",source.sha.as_deref().unwrap_or(""),vec![source.sha.as_deref().unwrap_or("").to_owned()]));}
    for path in &node.paths{let kind=if path.source_map&& (path.value==source.path||(path.allow_suffix&&path.value.ends_with(&format!("/{}",source.path)))){Some("source-map-original-path")}else{None};if let Some(kind)=kind{signals.push(signal(kind,&source.path,vec![path.value.clone()]));}}
    let all=node.paths.iter().filter(|path|!path.source_map).collect::<Vec<_>>();let exact=all.iter().filter(|path|path.value==source.path).map(|p|p.value.clone()).collect::<Vec<_>>();if !exact.is_empty(){signals.push(signal("current-path-exact",&source.path,exact));}
    let suffix=all.iter().filter(|path|path.allow_suffix&&path.value!=source.path&&path.value.ends_with(&format!("/{}",source.path))).map(|p|p.value.clone()).collect::<Vec<_>>();if !suffix.is_empty(){signals.push(signal("current-path-suffix",&source.path,suffix));}
    let canonical=source.path.clone();let unicode=all.iter().filter(|path|path.value==canonical&&path.value!=source.path).map(|p|p.value.clone()).collect::<Vec<_>>();if !unicode.is_empty(){signals.push(signal("unicode-equivalent-path",&source.path,unicode));}
    let base=source.path.rsplit('/').next().unwrap_or(&source.path);let bases=all.iter().filter(|path|path.value.rsplit('/').next()==Some(base)).map(|path|path.value.clone()).collect::<Vec<_>>();if !bases.is_empty(){signals.push(signal("basename-match",base,bases));}
    let ext=source.path.rsplit('/').next().unwrap_or(&source.path).rsplit_once('.').map(|(_,ext)|format!(".{}",ext.to_lowercase())).unwrap_or_default();let exts=all.iter().filter(|path|path.value.rsplit('/').next().unwrap_or(&path.value).rsplit_once('.').is_some_and(|(_,e)|format!(".{}",e.to_lowercase())==ext)).map(|path|path.value.clone()).collect::<Vec<_>>();if !ext.is_empty()&&!exts.is_empty(){signals.push(signal("language-extension",&ext,exts));}
    let score=signals.iter().map(|sig|ev::u64_value(ev::get(sig,"weight")).unwrap_or(0)).sum();if score<20{return None;}let confidence=if signals.iter().any(|sig|ev::text(sig,"kind")==Some("exact-source-digest")){"exact"}else if signals.iter().any(|sig|matches!(ev::text(sig,"kind"),Some("source-map-original-path"|"current-path-exact"))){"high"}else if signals.iter().any(|sig|ev::text(sig,"kind")==Some("current-path-suffix")){"medium"}else{"low"};Some(Candidate{node:node.clone(),score,confidence:confidence.into(),signals})}

fn signal(kind:&str,value:&str,mut current:Vec<String>)->Json{current.sort();current.dedup();obj(vec![("kind",s(kind)),("weight",Num(WEIGHTS.iter().find(|(name,_)|*name==kind).map(|(_,weight)|*weight).unwrap_or(1).to_string())),("source_value",s(value)),("current_values",Arr(current.iter().map(|item|s(item)).collect()))])}
fn candidate_json(candidate:&Candidate)->Json{let mut fields=vec![("current_node_id",s(&candidate.node.id)),("current_node_kind",s(&candidate.node.kind))];if let Some(occurrence)=&candidate.node.file_occurrence{fields.push(("current_file_occurrence",occurrence.clone()));}fields.push(("representation_node_ids",Arr(candidate.node.representation_node_ids.iter().map(|id|s(id)).collect())));fields.push(("score",Num(candidate.score.to_string())));fields.push(("confidence",s(&candidate.confidence)));fields.push(("signals",Arr(candidate.signals.clone())));obj(fields)}
fn unique_texts(values:Vec<String>)->Vec<String>{let mut values=values;values.sort();values.dedup();values}
