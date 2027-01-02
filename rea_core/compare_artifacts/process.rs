use super::*;
use super::evidence as ev;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

const DIMENSIONS: &[&str] = &["terminal", "interaction", "exit", "filesystem", "process"];

pub fn call(args: &Json) -> Result<Json> {
    let left = ev::resolve(args.get("left")?)?;
    let right = ev::resolve(args.get("right")?)?;
    let left_capture = read_capture(&left, "left")?;
    let right_capture = read_capture(&right, "right")?;
    ensure_comparable(&left_capture, &right_capture, args)?;
    let trace_spec = match args.get("trace_spec") { Ok(value) => Some(value), Err(_) => None };
    let trace = trace_spec.map(|spec| evaluate_trace(&left_capture, &right_capture, spec)).transpose()?;
    let dimensions = compare_dimensions(&left_capture, &right_capture);
    let mut report = compare_report(&left_capture, &right_capture, dimensions, trace.as_ref());
    if let Some(trace) = trace { if let Obj(fields) = &mut report { fields.insert("trace".into(), trace); } }
    let mut parameters = vec![("left_evidence_id", s(&left.id)), ("right_evidence_id", s(&right.id))];
    if let Some(spec) = trace_spec { parameters.push(("trace_spec", spec.clone())); }
    if let Ok(max_age) = args.get("max_capture_age_ms") { parameters.push(("max_capture_age_ms", max_age.clone())); }
    let links = vec![left.id.clone(), right.id.clone()];
    let limitations = ev::array(&report, "limitations").unwrap_or(&[]).iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect();
    let evidence = ev::make_evidence("rea.process-comparison", "compare_process_captures", "rea-process", "REA process capture", "3", obj(parameters), report.clone(), limitations, links.clone());
    let status = ev::text(&report, "status").unwrap_or("unknown");
    let differing = DIMENSIONS.iter().copied().filter(|dimension| ev::text(&report, dimension).is_some_and(|status| status != "unchanged")).collect::<Vec<_>>().join(", ");
    let contradictory = status == "changed" && left.id != right.id;
    let unknown = if status == "unchanged" { None } else {
        Some(ev::unknown_question(
            format!("{} across: {} (comparison {})", if contradictory { "Process captures disagree" } else { "Process comparison is unknown" }, differing, ev::text(&evidence, "evidence_id").unwrap_or("")),
            "process-comparison",
            if contradictory { vec![left.id.clone()] } else { vec![left.id.clone(), right.id.clone()] },
            if contradictory { vec![right.id.clone()] } else { Vec::new() },
            "high", "capture_process_scenario", "Repeat both scenarios under the same controlled environment."))
    };
    ev::execution_output(evidence, vec![left.value, right.value], unknown)
}

#[derive(Clone)]
struct Capture {
    record: ev::Record,
    value: Json,
    manifest: Json,
    normalization: Json,
    truncated: bool,
    unknowns: Vec<Json>,
}

fn read_capture(record: &ev::Record, side: &str) -> Result<Capture> {
    if record.operation != "capture_process_scenario" || record.predicate != "rea.process-capture" {
        return Err(format!("Expected process capture Evidence on {side}; operation must be capture_process_scenario and predicate must be rea.process-capture"));
    }
    let provider = ev::get(&record.value, "provider");
    if ev::text(provider, "id") != Some("rea-process") || ev::text(provider, "version") != Some("3") || !matches!(ev::text(provider, "name"), Some("REA process capture" | "REA deterministic process harness")) {
        return Err(format!("{side} Evidence provider is not a supported process capture provider"));
    }
    let capture = &record.result;
    for key in ["manifest", "normalization", "frames", "rendered_frames", "interaction_events", "exit", "settlement", "process_samples", "filesystem_checkpoints", "event_journal", "filesystem_effects", "truncated", "truncation_details", "limitations", "residual_unknowns"] {
        if !ev::has(capture, key) { return Err(format!("{side} process capture is missing {key}")); }
    }
    let manifest = capture.get("manifest")?.clone();
    let normalization = capture.get("normalization")?.clone();
    if !ev::has(&manifest, "comparison_contract") || !ev::has(&manifest, "comparison_contract_sha256") || ev::array(capture, "limitations").is_none() || ev::array(capture, "residual_unknowns").is_none() {
        return Err(format!("{side} process capture does not match its schema"));
    }
    if !matches!(ev::get(capture, "truncated"), Bool(_)) { return Err(format!("{side} process capture truncation flag is invalid")); }
    let unknowns = ev::array(capture, "residual_unknowns").unwrap_or(&[]).to_vec();
    Ok(Capture { record: record.clone(), value: capture.clone(), manifest, normalization, truncated: matches!(ev::get(capture,"truncated"),Bool(true)), unknowns })
}

fn ensure_comparable(left: &Capture, right: &Capture, args: &Json) -> Result<()> {
    let lhash = ev::text(&left.manifest, "comparison_contract_sha256").unwrap_or("");
    let rhash = ev::text(&right.manifest, "comparison_contract_sha256").unwrap_or("");
    if lhash != rhash {
        let l = ev::get(&left.manifest, "comparison_contract"); let r = ev::get(&right.manifest, "comparison_contract");
        let mut keys = BTreeSet::new(); if let Obj(fields) = l { keys.extend(fields.keys().cloned()); } if let Obj(fields) = r { keys.extend(fields.keys().cloned()); }
        let differing = keys.into_iter().filter(|key| ev::get(l,key) != ev::get(r,key)).collect::<Vec<_>>();
        return Err(format!("Process captures have incompatible comparison contracts{}{}. Capture both scenarios with the same values for these fields, then compare them.", if differing.is_empty() { "" } else { "; these scenario fields differ: " }, differing.join(", ")));
    }
    if let Ok(max_age) = args.get("max_capture_age_ms") {
        let max_age = ev::u64_value(max_age).ok_or("max_capture_age_ms must be an integer")?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| error.to_string())?.as_millis() as i128;
        let stale = [("left", left), ("right", right)].into_iter().filter_map(|(side, capture)| {
            let completed = ev::text(&capture.manifest,"completed_at")?;
            let completed_ms = parse_iso_ms(completed)?;
            let age = now - completed_ms;
            (age > max_age as i128).then(|| format!("{side} completed at {completed} ({} ms ago)", age.max(0)))
        }).collect::<Vec<_>>();
        if !stale.is_empty() { return Err(format!("Process capture exceeds max_capture_age_ms {max_age}: {}. Recapture the stale scenario or raise max_capture_age_ms.", stale.join("; "))); }
    }
    Ok(())
}

fn parse_iso_ms(value: &str) -> Option<i128> {
    let (date, time) = value.split_once('T')?;
    let mut d = date.split('-'); let year = d.next()?.parse::<i64>().ok()?; let month = d.next()?.parse::<i64>().ok()?; let day = d.next()?.parse::<i64>().ok()?;
    let time = time.strip_suffix('Z').or_else(|| time.split_once('+').map(|p| p.0)).unwrap_or(time);
    let (clock, fraction) = time.split_once('.').unwrap_or((time,"")); let mut t=clock.split(':');let hour=t.next()?.parse::<i64>().ok()?;let minute=t.next()?.parse::<i64>().ok()?;let second=t.next()?.parse::<i64>().ok()?;
    let millis = if fraction.is_empty(){0}else{format!("{fraction:0<3}").get(..3)?.parse::<i64>().ok()?};
    let mut y=year;if month<=2{y-=1;}let era=if y>=0{y}else{y-399}/400;let yoe=y-era*400;let mp=month+if month>2{-3}else{9};let doy=(153*mp+2)/5+day-1;let doe=yoe*365+yoe/4-yoe/100+doy;let days=era*146097+doe-719468;
    Some(((days*86400+hour*3600+minute*60+second)*1000+millis) as i128)
}

fn compare_dimensions(left: &Capture, right: &Capture) -> BTreeMap<&'static str, &'static str> {
    let same_normalization = ev::canonical_json(&left.normalization) == ev::canonical_json(&right.normalization);
    let classify = |dimension: &'static str, source: &'static str| {
        if !same_normalization || has_unknown(left, dimension) || has_unknown(right, dimension) || source_truncated(left, source) || source_truncated(right, source) || (dimension == "filesystem" && (unknown_fs(left) || unknown_fs(right)) && !known_fs_difference(left,right)) { return "unknown"; }
        let l = dimension_observations(left, dimension); let r = dimension_observations(right, dimension);
        classify_collection(&l,&r)
    };
    let mut result = BTreeMap::new();
    result.insert("terminal", classify("terminal", "terminal_rendered"));
    result.insert("interaction", classify("interaction", "interaction"));
    result.insert("exit", if has_unknown(left,"exit")||has_unknown(right,"exit") {"unknown"} else if ev::canonical_json(&Arr(dimension_observations(left,"exit")))==ev::canonical_json(&Arr(dimension_observations(right,"exit"))){"unchanged"}else{"changed"});
    result.insert("filesystem", classify("filesystem", "filesystem"));
    result.insert("process", classify("process", "process"));
    result
}

fn classify_collection(left:&[Json],right:&[Json])->&'static str{if same_values(left,right){"unchanged"}else if left.is_empty(){"added"}else if right.is_empty(){"removed"}else{"changed"}}
fn same_values(left:&[Json],right:&[Json])->bool{left.len()==right.len()&&left.iter().zip(right).all(|(a,b)|ev::canonical_json(a)==ev::canonical_json(b))}

fn dimension_observations(capture:&Capture,dimension:&str)->Vec<Json>{
    match dimension{
        "terminal"=>{
            let mut rows=ev::array(&capture.value,"frames").unwrap_or(&[]).iter().map(|frame|obj(vec![("kind",s("raw")),("sequence",ev::get(frame,"sequence").clone()),("data",ev::get(frame,"data").clone())])).collect::<Vec<_>>();
            rows.extend(ev::array(&capture.value,"rendered_frames").unwrap_or(&[]).iter().map(|frame|remove_fields(frame,&["at_ms"]).map(|value|obj(vec![("kind",s("rendered")),("frame",value)])).unwrap_or(Null)));rows
        }
        "interaction"=>ev::array(&capture.value,"interaction_events").unwrap_or(&[]).iter().map(|item|remove_fields(item,&["dispatched_at_ms"]).unwrap_or(Null)).collect(),
        "exit"=>{
            let exit=ev::get(&capture.value,"exit");let settlement=ev::get(&capture.value,"settlement");
            let mut exit=remove_fields(exit,&["finalization","elapsed_ms"]).unwrap_or(Null);
            if ev::has(ev::get(&capture.value,"exit"),"finalization") {if let Obj(fields)=&mut exit{fields.insert("finalization".into(),finalization_projection(ev::get(&capture.value,"exit")));}}
            let settlement=remove_fields(settlement,&["elapsed_ms"]).unwrap_or(Null);
            if let Obj(fields)=&mut exit { fields.insert("settlement".into(),settlement); }
            vec![exit]
        }
        "filesystem"=>ev::array(&capture.value,"filesystem_checkpoints").unwrap_or(&[]).iter().map(|item|remove_fields(item,&["at_ms"]).unwrap_or(Null)).collect(),
        "process"=>ev::array(&capture.value,"process_samples").unwrap_or(&[]).iter().map(|item|remove_fields(item,&["at_ms"]).unwrap_or(Null)).collect(),
        _=>Vec::new()
    }
}

fn finalization_projection(exit:&Json)->Json{
    let finalization=ev::get(exit,"finalization");if finalization==&Null{return Null;}
    let mut value=remove_fields(finalization,&["elapsed_ms"]).unwrap_or(Null);
    if let Obj(fields)=&mut value{if let Some(signals)=fields.get_mut("signals"){if let Arr(items)=signals{for signal in items{if let Obj(fields)=signal{fields.remove("sent_at_ms");}}}}}
    value
}

fn remove_fields(value:&Json,omit:&[&str])->Option<Json>{match value{Obj(fields)=>Some(Obj(fields.iter().filter(|(key,_)|!omit.contains(&key.as_str())).map(|(k,v)|(k.clone(),v.clone())).collect())),_=>Some(value.clone())}}

fn has_unknown(capture:&Capture,scope:&str)->bool{capture.unknowns.iter().any(|item|ev::text(item,"scope")==Some(scope))}
fn unknown_fs(capture:&Capture)->bool{ev::array(&capture.value,"filesystem_effects").unwrap_or(&[]).iter().any(|item|ev::text(item,"status")==Some("unknown"))||ev::array(&capture.value,"filesystem_checkpoints").unwrap_or(&[]).iter().any(|checkpoint|ev::array(checkpoint,"effects").unwrap_or(&[]).iter().any(|item|ev::text(item,"status")==Some("unknown")))}
fn known_fs_difference(left:&Capture,right:&Capture)->bool{let a=dimension_observations(left,"filesystem");let b=dimension_observations(right,"filesystem");!same_values(&a,&b)}
fn source_truncated(capture:&Capture,source:&str)->bool{
    let details=ev::get(&capture.value,"truncation_details");
    let omitted=|name:&str|{let item=ev::get(details,name);ev::u64_value(ev::get(item,"observed_frames")).unwrap_or(0)>ev::u64_value(ev::get(item,"retained_frames")).unwrap_or(0)};
    match source{
        "terminal_raw"=>omitted("raw_terminal"),
        "terminal_rendered"=>omitted("raw_terminal")||omitted("rendered_terminal"),
        "filesystem"=>["filesystem_before","filesystem_after"].iter().any(|name|{let v=ev::get(details,name);matches!(ev::get(v,"enumeration_truncated"),Bool(true))||ev::array(v,"enumeration_omissions").is_some_and(|items|!items.is_empty())||ev::array(v,"hash_omissions").is_some_and(|items|!items.is_empty())}),
        "process"=>matches!(ev::get(ev::get(details,"process"),"sampling_partial"),Bool(true)),
        _=>false
    }
}

fn compare_report(left:&Capture,right:&Capture,dimensions:BTreeMap<&str,&str>,trace:Option<&Json>)->Json{
    let mut statuses=dimensions.clone();
    if let Some(trace)=trace{
        let verdict=ev::text(trace,"verdict").unwrap_or("unknown");
        if verdict=="different"{
            if let Some(diag)=trace.get("diagnostic").ok().filter(|v|*v!=&Null){
                for loc in ev::array(diag,"locations").unwrap_or(&[]){let dim=match ev::text(loc,"collection"){Some("frames"|"rendered_frames")=>"terminal",Some("interaction_events")=>"interaction",Some("lifecycle")=>"exit",Some("filesystem_checkpoints")=>"filesystem",Some("process_samples")=>"process",_=>continue};statuses.insert(dim,"changed");}
            }
        }
    }
    let status=if statuses.values().any(|v|*v=="truncated"){"truncated"}else if statuses.values().any(|v|*v=="contradiction"){"contradiction"}else if statuses.values().any(|v|matches!(*v,"changed"|"added"|"removed")){"changed"}else if statuses.values().any(|v|*v=="unknown"){"unknown"}else{"unchanged"};
    let first=first_divergence(left,right,&statuses,trace);
    let mut limitations=Vec::new();for capture in [left,right]{limitations.extend(ev::array(&capture.value,"limitations").unwrap_or(&[]).iter().filter_map(|item|item.text().ok().map(str::to_owned)));limitations.extend(capture.unknowns.iter().filter_map(|item|ev::text(item,"reason").map(str::to_owned)));}
    if ev::canonical_json(&left.normalization)!=ev::canonical_json(&right.normalization){limitations.push("Capture normalization rules differ.".into());}
    let mut fields=vec![("status",s(status))];for dimension in DIMENSIONS{fields.push((dimension,s(statuses.get(dimension).copied().unwrap_or("unknown"))));}fields.push(("first_divergence",first));fields.push(("limitations",Arr(ev::unique_strings(limitations).into_iter().map(|value|s(&value)).collect())));obj(fields)
}

fn first_divergence(left:&Capture,right:&Capture,statuses:&BTreeMap<&str,&str>,trace:Option<&Json>)->Json{
    if left.truncated||right.truncated{return obj(vec![("status",s("unknown")),("reason",s("Incomplete observations prevent locating the first divergence; unaffected dimensions retain their comparisons."))]);}
    if unknown_fs(left)||unknown_fs(right){return obj(vec![("status",s("unknown")),("reason",s("Unresolved filesystem effects prevent locating the first divergence, even when another change is observed."))]);}
    if statuses.values().all(|value| *value == "unchanged"){return obj(vec![("status",s("none"))]);}
    for dimension in DIMENSIONS{
        if statuses.get(dimension)==Some(&"unknown"){continue;}
        let l=dimension_observations(left,dimension);let r=dimension_observations(right,dimension);
        if let Some(index)=(0..l.len().max(r.len())).find(|i|l.get(*i).map(ev::canonical_json)!=r.get(*i).map(ev::canonical_json)){
            let lv=l.get(index).cloned().unwrap_or(Null);let rv=r.get(index).cloned().unwrap_or(Null);let fields=diff_fields(&lv,&rv);
            return obj(vec![("status",s("found")),("dimension",s(dimension)),("index",Num(index.to_string())),("left_at_ms",timestamp_at(left,dimension,index)),("right_at_ms",timestamp_at(right,dimension,index)),("fields",Arr(fields.into_iter().map(|v|s(&v)).collect())),("left",lv),("right",rv)]);
        }
    }
    if trace.is_some_and(|value|matches!(ev::text(value,"verdict"),Some("different"|"unknown"))){return obj(vec![("status",s("unknown")),("reason",s("The declared trace differs or has insufficient journal evidence; per-source observations cannot locate its first cross-source divergence."))]);}
    if !left.unknowns.is_empty()||!right.unknowns.is_empty(){return obj(vec![("status",s("unknown")),("reason",s("Residual unknowns prevent proving that no divergence occurred."))]);}
    obj(vec![("status",s("none"))])
}
fn timestamp_at(capture:&Capture,dimension:&str,index:usize)->Json{let name=match dimension{"terminal"=>"rendered_frames","interaction"=>"interaction_events","exit"=>"exit","filesystem"=>"filesystem_checkpoints","process"=>"process_samples",_=>return Null};let item=if name=="exit"{ev::get(&capture.value,name)}else{ev::array(&capture.value,name).and_then(|items|items.get(index)).unwrap_or(&Null)};let value=if dimension=="interaction"{ev::get(item,"dispatched_at_ms")}else{ev::get(item,"at_ms")};if value==&Null{Null}else{value.clone()}}

fn diff_fields(left:&Json,right:&Json)->Vec<String>{fn walk(l:&Json,r:&Json,path:String,out:&mut Vec<String>){if out.len()>=8||ev::canonical_json(l)==ev::canonical_json(r){return;}match(l,r){(Obj(lf),Obj(rf))=>{let mut keys=BTreeSet::new();keys.extend(lf.keys().cloned());keys.extend(rf.keys().cloned());for key in keys{let child=if path.is_empty(){key.clone()}else{format!("{path}.{key}")};walk(lf.get(&key).unwrap_or(&Null),rf.get(&key).unwrap_or(&Null),child,out);}},(Arr(la),Arr(ra))=>{for i in 0..la.len().max(ra.len()){walk(la.get(i).unwrap_or(&Null),ra.get(i).unwrap_or(&Null),format!("{path}[{i}]"),out);}},_=>out.push(if path.is_empty(){"$".into()}else{path})}}let mut out=Vec::new();walk(left,right,String::new(),&mut out);out.sort();out}

fn evaluate_trace(left:&Capture,right:&Capture,spec:&Json)->Result<Json>{
    let events=ev::array(spec,"events").ok_or("trace_spec.events must be a nonempty array")?;if events.is_empty(){return Err("trace_spec.events must contain at least one item".into());}
    let language=spec.get("language")?;let kind=ev::text(language,"kind").ok_or("trace_spec.language.kind is required")?;
    let (left_eval,left_diagnostic)=evaluate_trace_side(left,events,language,kind)?;let (right_eval,right_diagnostic)=evaluate_trace_side(right,events,language,kind)?;
    let outcomes=ev::text(&left_eval,"status")!=ev::text(&right_eval,"status")||ev::array(&left_eval,"raw_trace").map(|a|a.len())!=ev::array(&right_eval,"raw_trace").map(|a|a.len())||ev::array(&left_eval,"raw_trace").unwrap_or(&[]).iter().zip(ev::array(&right_eval,"raw_trace").unwrap_or(&[])).any(|(a,b)|ev::text(a,"event_id")!=ev::text(b,"event_id"));
    let verdict=if ev::text(&left_eval,"status")==Some("unknown")||ev::text(&right_eval,"status")==Some("unknown"){"unknown"}else if ev::text(&left_eval,"status")==Some("pass")&&ev::text(&right_eval,"status")==Some("pass"){"equivalent"}else if outcomes{"different"}else{"nonconforming"};
    let diagnostic=if left_diagnostic!=Null{diagnostic_with_side(left_diagnostic,"left")}else if right_diagnostic!=Null{diagnostic_with_side(right_diagnostic,"right")}else{Null};
    Ok(obj(vec![("verdict",s(verdict)),("left",left_eval),("right",right_eval),("diagnostic",diagnostic)]))
}

fn evaluate_trace_side(capture:&Capture,events:&[Json],language:&Json,language_kind:&str)->Result<(Json,Json)>{
    let incomplete=events.iter().filter_map(|event|ev::text(event,"source")).any(|source|source_truncated(capture,source))||capture.unknowns.iter().any(|unknown|events.iter().any(|event|source_scope(ev::text(event,"source").unwrap_or("")).is_some_and(|scope|ev::text(unknown,"scope")==Some(scope))));
    if ev::array(&capture.value,"event_journal").is_none_or(|items|items.is_empty()) {return Ok((unknown_trace(Vec::new()),obj(vec![("kind",s("journal")),("message",s("Capture has no cross-source event journal.")),("event_ids",Arr(Vec::new())),("locations",Arr(Vec::new()))])));}
    let mut raw_trace=Vec::new();let mut locations_by_id:BTreeMap<String,Vec<Json>>=BTreeMap::new();let source_set=events.iter().filter_map(|event|ev::text(event,"source")).collect::<BTreeSet<_>>();
    for location in ev::array(&capture.value,"event_journal").unwrap_or(&[]){
        let projected=project_location(capture,location);let Some((source,payload))=projected else{continue};if !source_set.contains(source){continue;}
        let event=events.iter().find(|event|ev::text(event,"source")==Some(source)&&comparable(ev::get(event,"exact"),ev::array(event,"ignore_fields").unwrap_or(&[]))==comparable(&payload,ev::array(event,"ignore_fields").unwrap_or(&[])));
        let Some(event)=event else{return if incomplete{Ok((unknown_trace(raw_trace),Null))}else{Ok(failed_trace(&raw_trace,"predicate","Observed event does not match any declared exact predicate.",Vec::new(),vec![location.clone()]))};};
        let id=ev::text(event,"id").unwrap_or("").to_owned();let l=pick_location(location);raw_trace.push(obj(vec![("event_id",s(&id)),("location",l.clone())]));locations_by_id.entry(id).or_default().push(l);
    }
    if incomplete{return Ok((unknown_trace(raw_trace),Null));}
    for event in events{let id=ev::text(event,"id").unwrap_or("");let count=locations_by_id.get(id).map(Vec::len).unwrap_or(0);let (min,max)=cardinality(event);if count<min||count>max{return Ok(failed_trace(&raw_trace,"cardinality",&format!("{id} observed {count} times; expected {min}..{max}."),vec![s(id)],locations_by_id.get(id).cloned().unwrap_or_default()));}}
    let mut satisfied=Vec::new();
    if language_kind=="partial_order"{
        let mut failure=None;
        for edge in ev::array(language,"happens_before").unwrap_or(&[]) {
            let before=ev::text(edge,"before").unwrap_or("");
            let after=ev::text(edge,"after").unwrap_or("");
            let b=locations_by_id.get(before).and_then(|items|items.last());
            let a=locations_by_id.get(after).and_then(|items|items.first());
            if b.is_none() && a.is_some() {
                failure=Some(("edge",format!("{before} is required when {after} occurs."),vec![s(before),s(after)],vec![a.unwrap().clone()]));
                break;
            }
            if b.is_some() && a.is_some() && order_key(b.unwrap()) >= order_key(a.unwrap()) {
                failure=Some(("edge",format!("{before} must happen before {after}."),vec![s(before),s(after)],vec![b.unwrap().clone(),a.unwrap().clone()]));
                break;
            }
            satisfied.push(s(&format!("happens_before:{before}:{after}")));
        }
        if let Some((kind,message,ids,locations))=failure{return Ok(failed_trace(&raw_trace,kind,&message,ids,locations));}
        for edge in ev::array(language,"not_before").unwrap_or(&[]) {
            let id=ev::text(edge,"event").unwrap_or("");
            let anchor=ev::text(edge,"anchor").unwrap_or("");
            let e=locations_by_id.get(id).and_then(|items|items.first());
            let a=locations_by_id.get(anchor).and_then(|items|items.first());
            if e.is_some() && a.is_none() {
                return Ok(failed_trace(&raw_trace,"edge",&format!("{anchor} is required when {id} occurs."),vec![s(id),s(anchor)],vec![e.unwrap().clone()]));
            }
            if e.is_some() && a.is_some() && order_key(e.unwrap()) < order_key(a.unwrap()) {
                return Ok(failed_trace(&raw_trace,"edge",&format!("{id} must not occur before {anchor}."),vec![s(id),s(anchor)],vec![e.unwrap().clone(),a.unwrap().clone()]));
            }
            satisfied.push(s(&format!("not_before:{id}:{anchor}")));
        }
        for group in ev::array(language,"unordered_groups").unwrap_or(&[]){let ids=ev::array(group,"events").unwrap_or(&[]).iter().filter_map(|item|item.text().ok()).collect::<Vec<_>>();satisfied.push(s(&format!("unordered:{}",ids.join(":"))));}
        for key in ["prefix","suffix"]{let ids=ev::array(language,key).unwrap_or(&[]).iter().filter_map(|item|item.text().ok()).collect::<Vec<_>>();if !ids.is_empty(){let observed=raw_trace.iter().filter_map(|item|ev::text(item,"event_id")).collect::<Vec<_>>();let actual=if key=="prefix"{observed.iter().take(ids.len()).copied().collect::<Vec<_>>()}else{observed.iter().rev().take(ids.len()).rev().copied().collect()};if actual!=ids{return Ok(failed_trace(&raw_trace,key,&format!("Observed trace does not satisfy the declared {key}."),ids.iter().map(|id|s(id)).collect(),raw_trace.iter().map(|item|ev::get(item,"location").clone()).collect()));}satisfied.push(s(&format!("{key}:{}",ids.join(":"))));}}
        Ok((obj(vec![("status",s("pass")),("matched_variant",Null),("satisfied_constraints",Arr(satisfied)),("raw_trace",Arr(raw_trace))]),Null))
    }else if language_kind=="finite_traces"{
        let observed=raw_trace.iter().filter_map(|item|ev::text(item,"event_id")).collect::<Vec<_>>();let evaluation=evaluate_finite_trace(&observed,language);if let Some(variant)=evaluation.variant{return Ok((obj(vec![("status",s("pass")),("matched_variant",s(&variant)),("satisfied_constraints",Arr(vec![s(&format!("variant:{variant}"))])),("raw_trace",Arr(raw_trace))]),Null));}
        let locations=evaluation.location_indexes.iter().filter_map(|index|raw_trace.get(*index).map(|item|ev::get(item,"location").clone())).collect();Ok(failed_trace(&raw_trace,"trace","Observed events do not match any finite trace variant.",evaluation.event_ids.into_iter().map(|id|s(&id)).collect(),locations))
    }else{Err("trace_spec.language.kind must be partial_order or finite_traces".into())}
}

fn project_location(capture:&Capture,location:&Json)->Option<(&'static str,Json)>{let collection=ev::text(location,"collection")?;let index=ev::u64_value(ev::get(location,"index"))? as usize;let value=&capture.value;match collection{"frames"=>ev::array(value,"frames")?.get(index).map(|frame|("terminal_raw",obj(vec![("sequence",ev::get(frame,"sequence").clone()),("at_ms",ev::get(frame,"at_ms").clone()),("data",ev::get(frame,"data").clone())]))),"rendered_frames"=>ev::array(value,"rendered_frames")?.get(index).cloned().map(|item|("terminal_rendered",item)),"interaction_events"=>ev::array(value,"interaction_events")?.get(index).cloned().map(|item|("interaction",item)),"lifecycle"=>{if index==0{Some(("lifecycle",merge_event("exit",ev::get(value,"exit"))))}else if index==1{Some(("lifecycle",merge_event("settlement",ev::get(value,"settlement"))))}else{None}},"process_samples"=>ev::array(value,"process_samples")?.get(index).cloned().map(|item|("process",item)),"filesystem_checkpoints"=>ev::array(value,"filesystem_checkpoints")?.get(index).cloned().map(|item|("filesystem",item)),_=>None}}
fn merge_event(event:&str,value:&Json)->Json{let mut fields=match value{Obj(fields)=>fields.clone(),_=>BTreeMap::new().into()};fields.insert("event".into(),s(event));Obj(fields)}
fn pick_location(value:&Json)->Json{obj(vec![("collection",ev::get(value,"collection").clone()),("index",ev::get(value,"index").clone()),("capture_order",ev::get(value,"capture_order").clone())])}
fn comparable(value:&Json,ignored:&[Json])->String{if let Obj(fields)=value{ev::canonical_json(&Obj(fields.iter().filter(|(key,_)|!ignored.iter().any(|item|item.text().ok()==Some(key))).map(|(key,item)|(key.clone(),item.clone())).collect()))}else{ev::canonical_json(value)}}
fn cardinality(event:&Json)->(usize,usize){let card=ev::get(event,"cardinality");match ev::text(card,"kind").unwrap_or("required"){"optional"=>(0,1),"exact"=>{let n=ev::u64_value(ev::get(card,"count")).unwrap_or(0)as usize;(n,n)},"range"=>(ev::u64_value(ev::get(card,"min")).unwrap_or(0)as usize,ev::u64_value(ev::get(card,"max")).unwrap_or(0)as usize),_=>(1,1)}}
fn order_key(location:&Json)->u64{ev::u64_value(ev::get(location,"capture_order")).unwrap_or(0)}
fn unknown_trace(raw:Vec<Json>)->Json{obj(vec![("status",s("unknown")),("matched_variant",Null),("satisfied_constraints",Arr(Vec::new())),("raw_trace",Arr(raw))])}
fn failed_trace(raw:&[Json],kind:&str,message:&str,event_ids:Vec<Json>,locations:Vec<Json>)->(Json,Json){(obj(vec![("status",s("fail")),("matched_variant",Null),("satisfied_constraints",Arr(Vec::new())),("raw_trace",Arr(raw.to_vec()))]),obj(vec![("kind",s(kind)),("message",s(message)),("event_ids",Arr(event_ids)),("locations",Arr(locations))]))}
fn diagnostic_with_side(diagnostic:Json,name:&str)->Json{if let Obj(mut fields)=diagnostic{fields.insert("side".into(),s(name));Obj(fields)}else{Null}}

struct FiniteTraceEvaluation{variant:Option<String>,event_ids:Vec<String>,location_indexes:Vec<usize>}
fn evaluate_finite_trace(ids:&[&str],language:&Json)->FiniteTraceEvaluation{
    let mut best_prefix=None;let mut event_ids=Vec::new();let mut location_indexes=Vec::new();
    let record_mismatch=|offset:usize,missing:Vec<String>,unexpected:Vec<(String,usize)>,best:&mut Option<usize>,events:&mut Vec<String>,locations:&mut Vec<usize>|{
        if best.is_none_or(|current|offset>current){*best=Some(offset);events.clear();locations.clear();}
        if *best!=Some(offset){return;}
        for id in missing{if !events.contains(&id){events.push(id);}}
        for (id,index) in unexpected{if !events.contains(&id){events.push(id);}if !locations.contains(&index){locations.push(index);}}
    };
    for variant in ev::array(language,"variants").unwrap_or(&[]){
        let tokens=ev::array(variant,"trace").unwrap_or(&[]);let mut offset=0;let mut mismatch=false;
        for token in tokens{
            let expected=if let Ok(id)=token.text(){vec![id]}else{ev::array(token,"unordered").unwrap_or(&[]).iter().filter_map(|item|item.text().ok()).collect()};
            let actual=ids.get(offset..offset+expected.len()).unwrap_or(&[]);let mut remaining:BTreeMap<&str,usize>=BTreeMap::new();for id in &expected{*remaining.entry(id).or_default()+=1;}
            let mut unexpected=Vec::new();for (index,id) in actual.iter().enumerate(){match remaining.get_mut(id){Some(count) if *count>0=>{*count-=1;},_=>unexpected.push(((*id).to_owned(),offset+index))}}
            let missing=remaining.into_iter().flat_map(|(id,count)|std::iter::repeat_n(id.to_owned(),count)).collect::<Vec<_>>();
            if !missing.is_empty()||!unexpected.is_empty()||actual.len()<expected.len(){let omitted=finite_trace_omissions(ids,tokens);record_mismatch(offset,omitted.clone().unwrap_or(missing),if omitted.is_some(){Vec::new()}else{unexpected},&mut best_prefix,&mut event_ids,&mut location_indexes);mismatch=true;break;}
            offset+=expected.len();
        }
        if mismatch{continue;}
        if offset==ids.len(){return FiniteTraceEvaluation{variant:ev::text(variant,"id").map(str::to_owned),event_ids:Vec::new(),location_indexes:Vec::new()};}
        if let Some(id)=ids.get(offset){record_mismatch(offset,Vec::new(),vec![(String::from(*id),offset)],&mut best_prefix,&mut event_ids,&mut location_indexes);}
    }
    FiniteTraceEvaluation{variant:None,event_ids,location_indexes}
}
fn finite_trace_omissions(ids:&[&str],tokens:&[Json])->Option<Vec<String>>{
    let mut observed=0;let mut missing=Vec::new();
    for token in tokens{let expected=if let Ok(id)=token.text(){vec![id]}else{ev::array(token,"unordered").unwrap_or(&[]).iter().filter_map(|item|item.text().ok()).collect()};let mut remaining:BTreeMap<&str,usize>=BTreeMap::new();for id in expected{*remaining.entry(id).or_default()+=1;}
        while observed<ids.len(){let Some(id)=ids.get(observed)else{break;};let Some(count)=remaining.get_mut(id)else{break;};if *count==0{break;}*count-=1;observed+=1;}
        for(id,count)in remaining{for _ in 0..count{missing.push(id.to_owned());}}
    }
    (observed==ids.len()&&!missing.is_empty()).then_some(missing)
}

fn source_scope(source:&str)->Option<&'static str>{match source{"terminal_raw"|"terminal_rendered"=>Some("terminal"),"lifecycle"=>Some("exit"),"filesystem"=>Some("filesystem"),"process"=>Some("process"),"interaction"=>Some("interaction"),_=>None}}
