//! Request attribution. A URL occurrence is a lead, never a sending-code finding.
use super::{Json, Json::*, Result, obj, s};
use super::rea_owned::*;
use std::path::Path;

fn send_line(line: &str) -> bool {
    ["fetch(","fetch (","axios.",".request(",".send(",".send (",".SendAsync(",".PostAsync(",".GetAsync(",".execute(",".enqueue(","curl_easy_perform(","WinHttpSendRequest(","HttpSendRequest", "http.Get(","http.Post(","client.get(","client.post(","client.put(","client.delete(",".openConnection(",".connect(",".write_all(","sendto(","send("].iter().any(|x|line.contains(x))
}
fn function(lines:&[&str],line:usize)->String {
    lines[..=line].iter().rev().find(|l|["fn ","function ","=>", " void ","async ","func ","public ","private ","protected ","static ",".method "].iter().any(|k|l.contains(k))).map(|l|l.trim().to_string()).unwrap_or_else(||"top-level".into())
}
fn source_location(root:&Path,frame:&Json)->Result<Json>{
    let supplied=text(frame,"file");
    let supplied=if supplied.is_empty(){text(frame,"url").trim_start_matches("file:///")}else{supplied};
    let path=if Path::new(supplied).is_absolute(){Path::new(supplied).to_path_buf()}else{root.join(supplied)};
    let bytes=read(&path)?;let body=std::str::from_utf8(&bytes).map_err(|e|e.to_string())?;
    let line=num(frame,"line") as usize;
    let lines:Vec<_>=body.lines().collect();
    if line==0 || line>lines.len(){return Err(format!("{}: source line {line} is absent",path.display()));}
    if !text(frame,"source_sha256").is_empty() && text(frame,"source_sha256")!=digest(&bytes){return Err(format!("{}: source changed since trace",path.display()));}
    let code=lines[line-1];
    Ok(obj(vec![("file",s(&path.to_string_lossy())),("line",n(line)),("function",s(&function(&lines,line-1))),("source_sha256",s(&digest(&bytes))),("code",s(code)),("send_boundary",Bool(send_line(code)))]))
}
fn body(request:&Json)->String {text(get(request,"postData"),"text").to_string()}
fn headers(request:&Json)->Vec<(String,String)> {
    let mut rows:Vec<_>=arr(get(request,"headers")).iter().map(|h|(text(h,"name").to_ascii_lowercase(),text(h,"value").to_string())).collect();rows.sort();rows
}
fn same_request(request:&Json,event:&Json)->bool{
    text(request,"method").eq_ignore_ascii_case(text(event,"method")) && text(request,"url")==text(event,"url") && body(request)==body(event) && headers(event).iter().all(|h|headers(request).contains(h))
}

pub fn inspect(a:&Json)->Result<Json>{
    let bytes=read(text(a,"path"))?;let har=super::parse(std::str::from_utf8(&bytes).map_err(|e|e.to_string())?)?;
    let entries=arr(get(get(&har,"log"),"entries"));
    if entries.is_empty(){return Err("HAR contains no log.entries".into());}
    let root=Path::new(text(a,"source_root"));
    let trace=if text(a,"trace").is_empty(){Arr(vec![])}else{read_json(text(a,"trace"))?};
    let trace_rows=if matches!(trace,Arr(_)){arr(&trace)}else{arr(get(&trace,"events"))};
    let mut used=std::collections::BTreeSet::new();let mut rows=Vec::new();let mut attributed=0;let mut waf_detected=0usize;
    let sites=if root.exists(){super::har_code::sites(root)?}else{vec![]};
    for (index,entry) in entries.iter().enumerate(){
        let request=get(entry,"request");let response=get(entry,"response");let mut evidence=Vec::new();let mut problems=Vec::new();
        // The trace is taken at the actual HTTP send boundary, not reconstructed from URL templates.
        for (ti,event) in trace_rows.iter().enumerate(){
            if used.contains(&ti)||!same_request(request,event){continue;}
            if num(event,"har_index")>0 && num(event,"har_index")!=index as u64+1{continue;}
            let mut frames=Vec::new();let mut verified=false;
            for frame in arr(get(event,"stack")) {match source_location(root,frame){Ok(f)=>{verified|=get(&f,"send_boundary")==&Bool(true);frames.push(f);},Err(e)=>problems.push(s(&e))}}
            if verified && text(event,"boundary")=="http_send" {
                evidence.push(obj(vec![("kind",s("send-boundary trace")),("trace_event",n(ti+1)),("request_sha256",s(&digest(request.string().as_bytes()))),("stack",Arr(frames)),("recorded_request",event.clone())]));used.insert(ti);break;
            }
        }
        // Chromium HAR stacks directly associate a request to its initiating call.
        if evidence.is_empty(){
            let mut stack=get(get(entry,"_initiator"),"stack");let mut frames=Vec::new();let mut verified=false;
            while stack!=&Null {
                for f in arr(get(stack,"callFrames")){
                    let mut normalized=f.clone();if let Obj(o)=&mut normalized{o.insert("line".into(),n(num(f,"lineNumber")+1));}
                    match source_location(root,&normalized){Ok(f)=>{verified|=get(&f,"send_boundary")==&Bool(true);frames.push(f);},Err(e)=>problems.push(s(&e))}
                }
                stack=get(stack,"parent");
            }
            if verified{evidence.push(obj(vec![("kind",s("HAR initiator stack")),("stack",Arr(frames))]));}
        }
        let candidates:Vec<_>=sites.iter().filter(|site|text(site,"resolved_url")==text(request,"url") && text(site,"method").eq_ignore_ascii_case(text(request,"method")) && (body(request).is_empty()||text(site,"resolved_body")==body(request))).cloned().collect();
        if evidence.is_empty() && candidates.len()==1 {evidence.push(obj(vec![("kind",s("source send call with resolved request dataflow")),("runtime_observed",Bool(false)),("sending_code",candidates[0].clone())]));}
        if !evidence.is_empty(){attributed+=1;}
        let mut leads=Vec::new();
        if evidence.is_empty() && root.is_dir(){
            for file in files(root)?{let data=read(&file)?;let Ok(source)=std::str::from_utf8(&data)else{continue;};let url=text(request,"url");
                for (ln,line) in source.lines().enumerate(){if !url.is_empty() && line.contains(url){leads.push(obj(vec![("file",s(&file.to_string_lossy())),("line",n(ln+1)),("code",s(line)),("interpretation",s("URL occurrence; runtime initiator or send trace needed"))]));}}
            }
        }
        let resp_status = u16::try_from(num(response, "status")).unwrap_or(0);
        let resp_headers: Vec<(String, String)> = arr(get(response, "headers"))
            .iter()
            .map(|h| (text(h, "name").to_string(), text(h, "value").to_string()))
            .collect();
        let resp_cookies: Vec<String> = arr(get(response, "cookies"))
            .iter()
            .map(|c| text(c, "name").to_string())
            .collect();
        let resp_body = text(get(response, "content"), "text");
        let waf = super::waf_classifier::classify(resp_status, &resp_headers, &resp_cookies, resp_body.as_bytes());
        if waf.is_some() { waf_detected += 1; }
        let mut row_fields = vec![("har_index",n(index+1)),("method",get(request,"method").clone()),("url",get(request,"url").clone()),("headers",get(request,"headers").clone()),("cookies",get(request,"cookies").clone()),("query",get(request,"queryString").clone()),("post_data",get(request,"postData").clone()),("response_status",get(response,"status").clone()),("sending_code",Arr(evidence.clone())),("status",s(if evidence.is_empty(){"UNRESOLVED"}else{"ATTRIBUTED"})),("leads",Arr(leads)),("diagnostics",Arr(problems))];
        if let Some(ref assessment) = waf {
            row_fields.push(("waf", super::waf_classifier::to_json(assessment)));
        }
        rows.push(obj(row_fields));
    }
    Ok(obj(vec![("har_sha256",s(&digest(&bytes))),("request_count",n(entries.len())),("attributed_count",n(attributed)),("unresolved_count",n(entries.len()-attributed)),("waf_detected_count",n(waf_detected)),("requests",Arr(rows)),("trace_contract",s("JSON array: method, url, headers, postData.text, boundary=http_send, optional har_index (1-based), stack=[{file,line,source_sha256}]. Collect at the application HTTP send boundary. All languages use the same byte and stack contract; URL occurrences alone remain unresolved."))]))
}
