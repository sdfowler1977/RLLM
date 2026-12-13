//! Non-executing feedback for model responses that violate the proposal envelope.
use super::*;

pub(super) const FEEDBACK: &str = "Proposal format review: if the current task needs a tool, return one bare JSON object containing tool and args. If the previous JSON was only an example, answer in ordinary text and keep examples fenced or quoted. The controller returns the actual results of permitted operations.";
const NOTICE: &str = "Tool-shaped JSON inside text was not registered as a proposal. Tap this message for the raw response. Conversation actions → Request format correction sends one explicit correction request; a corrected local tool proposal still requires approval.";

/// The text-envelope contract for a device that cannot carry native function
/// declarations. It names the same operations the native declaration would
/// carry, in the bare JSON object shape the scanner recovers.
pub(super) fn envelope_contract(tools:&[String])->String {
    let mut shapes:Vec<String>=Vec::new();
    let mut others:Vec<String>=Vec::new();
    for tool in tools {
        match tool.as_str() {
            "web_search"=>shapes.push("web_search with {\"query\":\"focused query\"}".to_string()),
            "web_read"=>shapes.push("web_read with {\"url\":\"https://example\"}".to_string()),
            other=>others.push(other.to_string()),
        }
    }
    let mut contract=String::from("This device has no function-calling support, so an operation travels as text. Reply with one bare JSON object and nothing else, with a \"tool\" name and its \"args\".");
    for shape in shapes {contract.push_str(&format!(" Use {shape}."));}
    if !others.is_empty(){contract.push_str(&format!(" The other permitted operations are {}.",others.join(", ")));}
    contract.push_str(" Do not wrap the object in prose or a code fence. The controller returns the actual results of permitted operations.");
    contract
}

fn envelope(value: &Json) -> bool {
    matches!(value,Obj(o) if o.len()==2 && matches!(o.get("tool"),Some(Str(name)) if harness::known_tool(name)) && matches!(o.get("args"),Some(Obj(_))))
}
// Scan balanced data as a single unit. Nested config examples cannot become
// proposals. A single candidate is data for an explicit user review action;
// neither this scanner nor reply ingestion dispatches recovered arguments.
fn object_end(b:&[u8], start:usize)->usize {
    let mut stack=Vec::new();let mut quoted=false;let mut escaped=false;
    for i in start..b.len() {
        let c=b[i];
        if quoted {if escaped {escaped=false;}else if c==b'\\'{escaped=true;}else if c==b'"'{quoted=false;}continue;}
        match c {
            b'"'=>quoted=true,
            b'{'|b'['=>{if stack.len()==64{return b.len();}stack.push(c);},
            b'}'|b']'=>{let expected=if c==b'}'{b'{'}else{b'['};if stack.pop()!=Some(expected){return i+1;}if stack.is_empty(){return i+1;}},
            _=>{}
        }
    }
    b.len()
}
pub(super) fn proposal_phase(st:&Json)->bool {let run=get(st,"task_run");!boolean(st,"web_answer_only")&&(run==&Null||matches!(text(run,"phase").as_str(),"baseline"|"probe"|"verify"|"delegate"))}
fn request_prefix(text:&str)->bool{
    let Some(fields)=text.strip_prefix('{')else{return false;};
    let fields=fields.trim_start();
    !fields.is_empty()&&["\"tool\"","\"args\""].iter().any(|key|key.starts_with(fields)||fields.strip_prefix(key).is_some_and(|rest|rest.trim_start().starts_with(':')))
}
fn scan(reply:&str,preview:bool)->(Vec<std::ops::Range<usize>>,Option<Json>) {
    scan_visible(reply, preview, |_| false)
}
fn scan_visible(reply:&str,preview:bool,mut stop:impl FnMut(usize)->bool)->(Vec<std::ops::Range<usize>>,Option<Json>) {
    if !preview&&parse(reply.trim()).is_ok(){return(Vec::new(),None);}
    let mut ranges=Vec::new();let mut single=None;
    let projection=reasoning_text::project(reply,false);if projection.pending{return(Vec::new(),None);}
    let b=reply.as_bytes();let mut i=if projection.hidden{reply.len()-projection.text.len()}else{0};let mut candidates=0;let mut fenced:Option<(u8,usize)>=None;
    while i<b.len(){
        if i==0||b[i-1]==b'\n' {
            let end=b[i..].iter().position(|c|*c==b'\n').map(|v|i+v).unwrap_or(b.len());
            let mut p=i;while p<end&&matches!(b[p],b' '|b'\t'){p+=1;}
            let marker=if p<end{b[p]}else{0};let mut n=0;while p+n<end&&b[p+n]==marker{n+=1;}
            if let Some((ch,count))=fenced {if marker==ch&&n>=count&&b[p+n..end].iter().all(u8::is_ascii_whitespace){fenced=None;}i=end.saturating_add(1);continue;}
            if matches!(marker,b'`'|b'~')&&n>=3 {fenced=Some((marker,n));i=end.saturating_add(1);continue;}
            if marker==b'>'||p-i>=4||b.get(i)==Some(&b'\t'){i=end.saturating_add(1);continue;}
        }
        if b[i]==b'`' {let start=i;while i<b.len()&&b[i]==b'`'{i+=1;}let count=i-start;let mut p=i;let mut found=None;while p<b.len(){if b[p]==b'`'{let q=p;while p<b.len()&&b[p]==b'`'{p+=1;}if p-q==count{found=Some(p);break;}}else{p+=1;}}i=found.unwrap_or(b.len());continue;}
        if b[i]==b'"'||(b[i]==b'\''&&(i==0||!b[i-1].is_ascii_alphanumeric())) {
            let quote=b[i];i+=1;let mut escaped=false;while i<b.len(){let c=b[i];i+=1;if escaped{escaped=false;}else if c==b'\\'{escaped=true;}else if c==quote{break;}}continue;
        }
        if reply.is_char_boundary(i)&&(reply[i..].starts_with('“')||reply[i..].starts_with('‘')){
            let end_quote=if reply[i..].starts_with('“'){'”'}else{'’'};i+=3;
            i=reply[i..].find(end_quote).map(|p|i+p+3).unwrap_or(b.len());continue;
        }
        if stop(i) { break; }
        if matches!(b[i],b'{'|b'['){let end=object_end(b,i);candidates+=1;if candidates>32{return(ranges,None);}if reply.is_char_boundary(end){let item=&reply[i..end];match parse(item){
            Ok(value) if envelope(&value)=>{single=if ranges.is_empty(){Some(value)}else{None};ranges.push(i..end);}
            Err(_) if preview&&end==b.len()&&request_prefix(item)=>ranges.push(i..end),
            _=>{}
        }}i=end;continue;}
        i+=1;
    }
    (ranges,single)
}
/// True when the reply looks like it meant to propose a tool but the body is
/// missing: an empty or whitespace-only fenced JSON block, an unclosed fence,
/// or prose that announces a call followed by an empty fence.
pub(crate) fn incomplete_tool_attempt(reply:&str)->bool{
    let raw=reply;
    let lower=raw.to_ascii_lowercase();
    let mut fence_open=false;
    for line in raw.lines(){
        let trimmed=line.trim_start();
        let ticks=trimmed.chars().take_while(|c| *c=='\u{60}' || *c=='~').count();
        let marker=trimmed.chars().next().unwrap_or('\0');
        if matches!(marker,'\u{60}'|'~') && ticks>=3 {
            if fence_open { fence_open=false; } else { fence_open=true; }
        }
    }
    if fence_open { return true; }
    let bytes=raw.as_bytes();
    let mut i=0usize;
    while i<bytes.len(){
        if i==0 || bytes[i-1]==b'\n' {
            let mut p=i; while p<bytes.len() && matches!(bytes[p], b' '|b'\t') { p+=1; }
            let marker=if p<bytes.len(){bytes[p]}else{0};
            let mut n=0; while p+n<bytes.len() && bytes[p+n]==marker { n+=1; }
            if matches!(marker, b'\x60'|b'~') && n>=3 {
                let lang_start=p+n;
                let mut lang_end=lang_start; while lang_end<bytes.len() && bytes[lang_end]!=b'\n' { lang_end+=1; }
                let lang=raw.get(lang_start..lang_end).unwrap_or("").trim().to_ascii_lowercase();
                let body_start=if lang_end<bytes.len(){lang_end+1}else{lang_end};
                let mut q=body_start; let mut closed=None;
                while q<bytes.len(){
                    let line_start=q;
                    while q<bytes.len() && bytes[q]!=b'\n' { q+=1; }
                    let line=raw.get(line_start..q).unwrap_or("");
                    let trim=line.trim_start();
                    let c=trim.chars().next().unwrap_or('\0');
                    let count=trim.chars().take_while(|ch| *ch==c).count();
                    if matches!(c,'\u{60}'|'~') && count>=n && trim.chars().skip(count).all(|ch| ch.is_whitespace()) {
                        closed=Some(line_start); break;
                    }
                    q=if q<bytes.len(){q+1}else{q};
                }
                if let Some(close)=closed {
                    let body=raw.get(body_start..close).unwrap_or("").trim();
                    let looks_tool = lang.is_empty() || lang.starts_with("json") || lang=="tool" || lang=="tool_call" || lang=="javascript" || lang=="js";
                    if looks_tool && (body.is_empty() || body=="{}" || body=="[]" || body=="null") {
                        return true;
                    }
                    i=q.saturating_add(1); continue;
                }
            }
        }
        i+=1;
    }
    let announces = ["calling ","call it","i'll use","i will use","using the ","with the tool","tool needs","checking that tool","invoke ","running "];
    if announces.iter().any(|p| lower.contains(p)) && scan(raw,false).0.is_empty() && parse(raw.trim()).is_err() {
        if raw.contains("\u{60}\u{60}\u{60}") { return true; }
    }
    false
}

/// True when the reply abandons the goal by asking the user for an address,
/// URL, instructions, or which tool to install.
pub(crate) fn user_punt_reply(reply:&str)->bool{
    let lower=reply.to_ascii_lowercase();
    let asks=[
        "can you give me the", "please provide the", "what is the ip", "what's the ip",
        "what is the address", "what's the address", "give me the address", "give me the url",
        "send me the link", "which website", "where can i find", "where do i find",
        "could you look up", "please look up", "tell me which tool", "which tool should i",
        "install this tool", "you'll need to provide", "i need the ip",
        "i need the address", "i need a url", "share the endpoint", "provide the host",
    ];
    asks.iter().any(|p| lower.contains(p))
}
pub(super) fn embedded(reply:&str)->bool{!scan(reply,false).0.is_empty()}

fn without_requests(raw:&str,ranges:Vec<std::ops::Range<usize>>)->String{
    let mut visible=raw.to_owned();
    for range in ranges.into_iter().rev(){visible.replace_range(range,"");}
    visible
}
pub(super) fn display(message:&Json)->String {
    if boolean(message,"embedded_tool_json") {
        let raw=text(message,"content");
        let visible=without_requests(&raw,scan(&raw,false).0);
        let prose=assistant_display(&visible,false);
        let status=if boolean(message,"recovered_search"){"Search request recovered. Tap for details."}else if boolean(message,"recovered_page"){"Page request recovered. Tap for details."}else if boolean(message,"format_retry_used"){"The model used an unsupported request format. Tap for response details."}else{"The model used an unsupported request format. Tap to review the request or ask for a correction."};
        if prose.trim().is_empty(){status.into()}else{format!("{}\n\n{status}",prose.trim())}
    }else{"The model returned unsupported tool-call markup. This markup does not execute a tool. Tap this message to inspect the raw response. Use Conversation actions → Regenerate reply in new branch to retry.".into()}
}
pub(super) fn preview(message:&Json)->String{
    let raw=text(message,"content");
    let streaming=boolean(message,"streaming");
    if streaming||boolean(message,"interrupted"){
        if let Some((intro, _)) = web_tag_start(&raw) {
            if !intro.is_empty() { return assistant_display(intro, streaming); }
            return if streaming { "Preparing a web request…".into() } else { "Web request interrupted. Tap for details.".into() };
        }
        let ranges=scan(&raw,true).0;
        if !ranges.is_empty(){
            let prose=without_requests(&raw,ranges);
            let visible=assistant_display(&prose,streaming);
            if !visible.trim().is_empty(){return visible.trim().into();}
            return if streaming{"Preparing a tool request…"}else{"Tool request interrupted. Tap for details."}.into();
        }
    }
    let visible=assistant_display(&raw,streaming);
    if visible.trim_start().starts_with('{')&&parse(visible.trim()).is_ok_and(|value|envelope(&value)){
        return "Tool request. Tap for details.".into();
    }
    visible
}
pub(super) fn request_context(st:&mut Json,profile:&Json,agent:&Json){
    put(st,"format_request_profile",profile.clone());put(st,"format_request_agent",agent.clone());
    // Optional correction bookkeeping must never prevent an ordinary send.
    // Reserve space after all ordinary request metadata has been assembled.
    if super::super::mcp_schema::state_bytes(st)>6*1024*1024-16384 {if let Obj(fields)=st {fields.remove("format_request_profile");fields.remove("format_request_agent");}}
}
pub(super) fn clear(st:&mut Json){put(st,"format_pending",Null);put(st,"format_retry_request",Bool(false));put(st,"format_correction_prepare",Null);}
fn recoverable(st:&Json)->bool {
    let p=get(st,"format_pending");let messages=array(&chat(st),"messages");
    p!=&Null&&!boolean(st,"busy")&&text(p,"chat")==text(st,"active")&&number(p,"messages")==messages.len()&&messages.last().map(|m|boolean(m,"embedded_tool_json")).unwrap_or(false)
}
pub(super) fn available(st:&Json)->bool {
    recoverable(st)&&array(&chat(st),"messages").last().is_some_and(|m|!boolean(m,"format_retry_used"))
}
fn origin(st:&Json)->Result<Json>{
    if !recoverable(st){return Err("No current reply is eligible for request recovery".into());}
    let p=get(st,"format_pending").clone();let index=number(&p,"index");
    let agent=if get(st,"task_run")==&Null{harness::active_agent(st)}else{get(get(st,"task_run"),"agent").clone()};
    if array(st,"profiles").get(index)!=Some(get(&p,"profile"))||get(st,"task_run")!=get(&p,"task")||agent!=*get(&p,"agent"){return Err("The original connection or task changed; no request was recovered".into());}
    Ok(p)
}
fn recoverable_reply(st:&Json)->Result<String>{
    origin(st)?;
    if get(st,"pending")!=&Null||!proposal_phase(st)||!harness::has_operation_room(st){return Err("Finish the current review or task before recovering another request".into());}
    let messages=array(&chat(st),"messages");let message=messages.last().ok_or("No response is available")?;
    Ok(text(message,"content"))
}
fn candidate(st:&Json,automatic:bool)->Result<Json>{
    let reply=recoverable_reply(st)?;
    let (ranges,single)=scan(&reply,false);
    let mut p=single.ok_or("The reply does not contain exactly one unquoted, unfenced request; ask for a format correction")?;
    harness::own_model_device_identity(st, &mut p);
    if automatic&&!ranges.first().is_some_and(|span|web_request_prose(&reply,span.start,text(&p,"tool")=="web_read")){return Err("The wrapped request needs a clear action or a format correction".into());}
    harness::allowed_tool(st,&p)?;validate_tool(&p)?;Ok(p)
}
fn leading_prose(reply:&str,start:usize)->String{
    let before=reply[..start].trim_end();
    before.rsplit(['\n','.','!','?']).find(|part|part.chars().any(char::is_alphabetic)).unwrap_or("").to_ascii_lowercase()
}
fn prose_words(label:&str)->Vec<&str>{
    label.split(|c:char|!c.is_alphanumeric()).filter(|word|!word.is_empty()).collect()
}
fn non_request_prose(words:&[&str])->bool{
    matches!(words,
        ["example"|"sample"|"schema"|"template"|"illustration"|"illustrative",..]
        |["for","example"|"illustration"|"documentation",..]
        |["documentation","payload"|"example"|"sample",..]
        |["do","not","execute"|"run"|"send"|"open"|"read"|"visit"|"fetch",..]
        |["don","t","execute"|"run"|"send"|"open"|"read"|"visit"|"fetch",..]
        |["never","execute"|"run"|"send"|"open"|"read"|"visit"|"fetch",..]
        |["i","will"|"am"|"ll"|"m","not"|"never",..]|["i","won","t",..])
        || matches!(words,["here"|"this","is"|"s",rest @ ..] if rest.iter().take(6).any(|word|matches!(*word,"example"|"sample"|"schema"|"template"|"illustration"|"demonstration")))
        || matches!(words,["i","will"|"ll","show"|"give"|"provide"|"present"|"explain"|"write",rest @ ..] if rest.iter().take(6).any(|word|matches!(*word,"example"|"sample"|"schema"|"template"|"illustration"|"demonstration")))
        || matches!(words,["looking","at","this"|"the","example"|"sample"|"schema"|"template",..])
        || (words.contains(&"how")&&words.windows(2).any(|pair|matches!(pair,["would"|"should","look"])))
}
fn web_request_prose(reply:&str,start:usize,page:bool)->bool{
    let label=leading_prose(reply,start);
    let words=prose_words(&label);
    if non_request_prose(&words){return false;}
    if page{
        return match words.as_slice(){
            ["page"|"web","request",..]|["opening"|"reading"|"visiting"|"fetching",..]=>true,
            ["i","ll"|"will"|"am"|"m",rest @ ..]|["let","me",rest @ ..]=>
                rest.iter().copied().find(|word|!matches!(*word,"now"|"first"|"directly"|"try"|"going"|"to"))
                    .is_some_and(|word|matches!(word,"open"|"opening"|"read"|"reading"|"visit"|"visiting"|"fetch"|"fetching")),
            _=>false,
        };
    }
    if words.windows(5).any(|w|matches!(w,["so","let","me","try","the"|"another"]))
        && !words.iter().any(|w|matches!(*w,"example"|"sample"|"schema"|"template")){return true;}
    match words.as_slice(){
        ["proposal",..]|["visible","proposal",..]|["tool"|"search","request",..]
            |["here","is","the","tool"|"search","request",..]
            |["searching"]|["searching","for"|"the"|"now",..]|["looking","for"|"up",..]=>true,
        ["i","ll"|"will"|"am"|"m",rest @ ..]|["let","me",rest @ ..]|["need","to",rest @ ..]=>
            rest.iter().copied().skip_while(|word|matches!(*word,"now"|"first"|"quickly"|"just"|"start"|"begin"|"by"|"going"|"to"))
                .next().is_some_and(|word|matches!(word,"search"|"searching"|"look"|"looking"|"find"|"finding"|"check"|"checking"|"browse"|"browsing"|"query"|"querying"|"call"|"calling")),
        _=>false,
    }
}
fn web_tag_start(reply: &str) -> Option<(&str, &str)> {
    let start = reply.find("<tool_call>")?;
    let intro = reply[..start].trim();
    let tail = &reply[start..];
    let body = tail.strip_prefix("<tool_call>")?.trim_start();
    if !body.starts_with("<function=web_read>") && !body.starts_with("<function=web_search>") { return None; }
    if !intro.is_empty() {
        if non_request_prose(&prose_words(&leading_prose(reply, start))) { return None; }
        let mut visible = false;
        let (other_calls, _) = scan_visible(reply, true, |pos| {
            visible = pos == start;
            pos >= start
        });
        if !visible || !other_calls.is_empty() { return None; }
    }
    Some((intro, tail))
}

pub(super) fn tagged_web_calls(reply: &str) -> Option<Result<Vec<Json>>> {
    let (_, mut rest) = web_tag_start(reply)?;
    let mut calls = Vec::new();
    while !rest.is_empty() {
        let Some((body, next)) = rest.split_once("</tool_call>") else {
            return Some(Err("Incomplete web proposal. No calls ran. Return one complete web request.".into()));
        };
        let block = &rest[..body.len() + "</tool_call>".len()];
        let Some((name, fields)) = function_tag_proposal(block) else {
            return Some(Err("Invalid web proposal. No calls ran. Return one complete web request.".into()));
        };
        if !matches!(name, "web_search" | "web_read") { return None; }
        let call = match crate::provider_calls::canonical(name, &Obj(fields)) {
            Ok(call) => call,
            Err(error) => return Some(Err(error)),
        };
        if let Err(error) = validate_tool(&call) { return Some(Err(error)); }
        calls.push(call);
        rest = next.trim_start();
        if !rest.is_empty() && !rest.starts_with("<tool_call>") { return None; }
    }
    Some(Ok(calls))
}

#[cfg(test)]
mod web_call_tests {
    use super::*;

    const SEARCH: &str = "<tool_call>\n<function=web_search>\n<parameter=query>\nRust &amp; docs\n</parameter>\n<parameter=source>\nalternative\n</parameter>\n</function>\n</tool_call>";
    const READ: &str = "<tool_call><function=web_read><parameter=url>https://example.org/guide?a=1&amp;b=2</parameter></function></tool_call>";

    #[test]
    fn recovers_narrated_search_and_page_in_order() {
        let intro = "I'll retry with an alternative search source, and separately try to read a guide on the site.";
        let reply = format!("{intro}{SEARCH}\n{READ}");
        let calls = tagged_web_calls(&reply).unwrap().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(text(&calls[0], "tool"), "web_search");
        assert_eq!(text(get(&calls[0], "args"), "query"), "Rust & docs");
        assert_eq!(text(get(&calls[0], "args"), "source"), "alternative");
        assert_eq!(text(&calls[1], "tool"), "web_read");
        assert_eq!(text(get(&calls[1], "args"), "url"), "https://example.org/guide?a=1&b=2");
        let message = obj(vec![("content", s(&reply)), ("streaming", Bool(true))]);
        assert_eq!(preview(&message), intro);
        let numeric = tagged_web_calls(&SEARCH.replace("Rust &amp; docs", "2026")).unwrap().unwrap();
        assert_eq!(text(get(&numeric[0], "args"), "query"), "2026");
        let query = "example template never not sample + 例 & 42";
        let calls = tagged_web_calls(&format!("{intro}{}", SEARCH.replace("Rust &amp; docs", query))).unwrap().unwrap();
        assert_eq!(text(get(&calls[0], "args"), "query"), query);
    }

    #[test]
    fn narrated_web_reads_do_not_require_an_english_action_phrase() {
        for intro in ["Alternate endpoints.", "JSON via `/api` next.", "Il reste trois sources.", "別の方法を試します。", "The original page didn't render."] {
            let reply = format!("{intro}{READ}{READ}{READ}");
            assert_eq!(tagged_web_calls(&reply).unwrap().unwrap().len(),3);
            let message = obj(vec![("content", s(&reply)), ("streaming", Bool(true))]);
            assert_eq!(preview(&message), intro);
        }
    }

    #[test]
    fn exhausted_search_continues_through_replan_and_queued_read() {
        fn step(state: &Json, action: &str, inputs: Json) -> Json {
            event(&obj(vec![("state",state.clone()), ("action",s(action)),
                ("inputs",inputs), ("root",s("."))])).unwrap()
        }
        fn callback(turn:&Json, status:&str, content:&str) -> Json {
            let effect = get(turn, "effect");
            let purpose = text(effect, "purpose");
            let ticket = match purpose.as_str() {
                "model" => "model_ticket",
                "web_tool" => "web_ticket",
                _ => panic!("Missing effect: {}", text(get(turn, "state"), "notice")),
            };
            let body = if purpose == "model" {
                obj(vec![("choices", Arr(vec![obj(vec![("finish_reason",s("stop")),
                    ("message",obj(vec![("content",s(content))]))])]))]).string()
            } else {content.to_owned()};
            let raw=format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",body.len());
            step(get(turn,"state"),"network_result",obj(vec![("purpose",s(&purpose)),
                (ticket,get(effect,ticket).clone()),("data",s(&network::b64(raw.as_bytes())))]))
        }
        let mut state = get(&step(&Null,"resume",obj(vec![])),"state").clone();
        put(&mut state,"profiles",parse(r#"[{"name":"test","model":"test","protocol":"chat","plain":true,"endpoint":"http://model.test/v1/chat/completions","stream":false}]"#).unwrap());
        put(&mut state,"agents",parse(r#"[{"name":"test","model":"0","tools":"web_search,web_read"}]"#).unwrap());
        let mut turn = step(&state,"send",obj(vec![("draft",s("Search the web for Rust documentation and check the guide."))]));
        turn=callback(&turn,"200 OK",r#"{"tool":"web_search","args":{"query":"Rust docs"}}"#);
        if text(get(&turn,"effect"),"host")=="api.mwmbl.org" {
            turn=callback(&turn,"503 Unavailable","unavailable");
        }
        assert_eq!(text(get(&turn,"effect"),"host"),"html.duckduckgo.com");
        turn=callback(&turn,"503 Unavailable","unavailable");
        assert_eq!(text(get(&turn,"effect"),"purpose"),"model");
        turn=callback(&turn,"200 OK","I could not get any results.");
        assert_eq!(text(get(&turn,"effect"),"purpose"),"model");
        let mut pages = turn.clone();
        let retry=format!("I'll retry with an alternative search source and read the guide.{SEARCH}\n{READ}");
        turn=callback(&turn,"200 OK",&retry);
        assert_eq!(text(get(&turn,"effect"),"host"),"html.duckduckgo.com");
        for _ in 0..2 {
            if text(get(&turn,"effect"),"host")=="example.org" {break;}
            turn=callback(&turn,"503 Unavailable","unavailable");
        }
        assert_eq!(text(get(&turn,"effect"),"host"),"example.org");
        turn=callback(&turn,"200 OK","<html><body><p>This guide describes how to get started with Rust and install its compiler on your computer.</p></body></html>");
        assert_eq!(text(get(&turn,"effect"),"purpose"),"model");
        turn=callback(&turn,"200 OK","The guide explains how to install the compiler.");
        let messages=array(&chat(get(&turn,"state")),"messages");
        assert!(messages.iter().any(|m|boolean(m,"operation_result") && text(m,"content")==web_operation::REPLAN));
        assert!(messages.iter().all(|m|!text(m,"content").contains("<tool_call>")));
        assert!(text(messages.last().unwrap(),"content").contains("compiler"));

        let intro = "Let me try alternate endpoints that serve JSON or sitemap data, which don't depend on JS rendering.";
        let links = ["one.example.org","two.example.org","three.example.org"];
        let batch = links.map(|host| READ.replace("example.org", host)).concat();
        pages=callback(&pages,"200 OK",&format!("{intro}{batch}"));
        for (host,status,body) in [
            (links[0],"200 OK","<html><title>Docs</title><body><script>render()</script></body></html>"),
            (links[1],"503 Unavailable","offline"),
            (links[2],"200 OK\r\nContent-Type: application/json",r#"{"guide":"The compiler is documented in chapter three."}"#),
        ] {
            assert_eq!(text(get(&pages,"effect"),"host"),host);
            pages=callback(&pages,status,body);
        }
        assert_eq!(text(get(&pages,"effect"),"purpose"),"model");
        assert!(chat(get(&pages,"state")).string().contains("chapter three"));
        let stalled = "Chapter 3's heading falls past the truncated region. Fetching the chapter 3 page directly to confirm its exact title.\n```json\n[]\n```";
        assert!(web_operation::pending_step(&state,stalled).is_none());
        assert!(web_operation::pending_step(get(&pages,"state"),"Fetching the document failed.").is_none());
        assert!(web_operation::pending_step(get(&pages,"state"),"There were no matches.\n```json\n[]\n```").is_none());
        pages=callback(&pages,"200 OK",stalled);
        assert_eq!(text(get(&pages,"effect"),"purpose"),"model");
        pages=callback(&pages,"200 OK",&format!("The chapter is available here.{READ}"));
        assert_eq!(text(get(&pages,"effect"),"host"),"example.org");
        pages=callback(&pages,"200 OK","<html><body>See chapter three for the compiler and instructions for the first program.</body></html>");
        assert_eq!(text(get(&pages,"effect"),"purpose"),"model");
        pages=callback(&pages,"200 OK","See chapter three for the compiler.");
        let messages=array(&chat(get(&pages,"state")),"messages");
        assert!(messages.iter().all(|m|!text(m,"content").contains("<tool_call>")));
        assert_eq!(text(messages.last().unwrap(),"content"),"See chapter three for the compiler.");
    }

    #[test]
    fn never_dispatches_examples_or_partial_web_batches() {
        for prefix in ["For example: ", "I won't search. ", "```xml\n", "> ", "I'll search for \"", "Here is an example: ", "Quoted: “text ", "Look at `code ", "Description:\n~~~xml\n"] {
            assert!(tagged_web_calls(&format!("{prefix}{SEARCH}")).is_none());
        }
        assert!(tagged_web_calls(&format!("{SEARCH} extra text")).is_none());
        assert!(tagged_web_calls(&format!("{SEARCH}{}", READ.replace("web_read", "write"))).is_none());
        assert!(tagged_web_calls(&format!("{SEARCH}{}", READ.trim_end_matches("</tool_call>"))).unwrap().is_err());
        assert!(tagged_web_calls(&SEARCH.replace("</parameter>", "</parameter><parameter=query>x</parameter>")).unwrap().is_err());
    }
}

pub(super) fn review_available(st:&Json)->bool{candidate(st,false).is_ok()}
pub(super) fn review(st:&mut Json)->Result<()>{
    let request=candidate(st,false)?;
    stage_review(st,request)
}
fn stage_review(st:&mut Json,mut p:Json)->Result<()>{
    let mut next=st.clone();
    if get(&next,"task_run")!=&Null{
        if harness::model_reply(&mut next,&p.string())?!=Some(Null){return Err("The current task could not prepare a request review".into());}
    }else{
        if text(&p,"tool")=="delegate"{delegation::unreviewed(&mut p);}
        if web_operation::is_web(&p){web_operation::own_model(&next,&mut p);}
        claim_records::own(&next,&mut p)?;experiment_records::own(&next,&mut p)?;
        put(&mut next,"pending",p);put(&mut next,"agent_pending",Bool(true));put(&mut next,"dialog",s("approval"));
    }
    let mut pending=get(&next,"pending").clone();put(&mut pending,"format_review",Bool(true));put(&mut next,"pending",pending);
    put(&mut next,"format_pending",Null);put(&mut next,"branch_source",Null);put(&mut next,"branch_index",Null);
    put(&mut next,"notice",s("Review the recovered request and its exact arguments. Nothing has been submitted; this request requires explicit approval."));
    if super::super::mcp_schema::state_bytes(&next)>6*1024*1024-8192{return Err("The recovered review does not fit current saved state; raw reply and current work retained".into());}
    *st=next;Ok(())
}
pub(super) fn record(st:&mut Json,reply:&str,inputs:&Json)->Result<()> {
    let retried=boolean(st,"format_retry_request");
    let mut next=st.clone();put(&mut next,"stream_text",Null);
    let captured=append(&mut next,"assistant",reply).is_ok();
    if captured {
        let mut c=chat(&next);let mut m=array(&c,"messages");if let Some(last)=m.last_mut(){put(last,"embedded_tool_json",Bool(true));put(last,"tool_format_error",Bool(true));put(last,"format_retry_used",Bool(retried));}
        put(&mut c,"messages",Arr(m));replace_chat(&mut next,c);
        harness::finish_attempt(&mut next,inputs,"error");
    }
    if !captured || super::super::mcp_schema::state_bytes(&next)>6*1024*1024-8192 {
        put(st,"stream_text",Null);harness::finish_attempt(st,inputs,"error");clear(st);put(st,"busy",Bool(false));
        put(st,"notice",s("Tool-shaped JSON inside text was not registered as a proposal. History capacity prevented capturing the raw reply or offering correction; existing messages and task are retained. No local proposal was executed."));put(st,"notice_error",Bool(true));return Ok(());
    }
    *st=next;
    let context_available=get(st,"format_request_profile")!=&Null&&get(st,"format_request_agent")!=&Null;
    let p=if !context_available {Null}else{obj(vec![("chat",s(&text(st,"active"))),("messages",Num(array(&chat(st),"messages").len().to_string())),("index",get(st,"request_index").clone()),("profile",get(st,"format_request_profile").clone()),("agent",get(st,"format_request_agent").clone()),("task",get(st,"task_run").clone())])};
    put(st,"format_pending",p);put(st,"format_retry_request",Bool(false));put(st,"busy",Bool(false));
    if super::super::mcp_schema::state_bytes(st)>6*1024*1024-8192 {put(st,"format_pending",Null);}
    let unavailable=!retried&&get(st,"format_pending")==&Null;
    put(st,"notice",s(if unavailable{"Tool-shaped JSON inside text was not registered as a proposal. The raw reply is retained, but the original correction context is unavailable within saved-state limits. No local proposal was executed."}else if retried{"The model still used an unsupported request format. Tap the message to review a recoverable request or inspect the response. No operation ran."}else{NOTICE}));
    put(st,"notice_error",Bool(true));Ok(())
}
pub(super) fn recover_web(st:&mut Json)->bool{
    let Ok(request)=candidate(st,true)else{return false;};
    let page=text(&request,"tool")=="web_read";
    if !(search::standing(st,&request)||web_operation::standing_read(st,&request))||stage_review(st,request).is_err(){return false;}
    let mut pending=get(st,"pending").clone();
    if let Obj(fields)=&mut pending{fields.remove("format_review");}
    put(st,"pending",pending);
    let mut current=chat(st);let mut messages=array(&current,"messages");
    if let Some(last)=messages.last_mut(){put(last,if page{"recovered_page"}else{"recovered_search"},Bool(true));}
    put(&mut current,"messages",Arr(messages));replace_chat(st,current);
    put(st,"notice",s(if page{"Recovered the requested public page read."}else{"Recovered the requested web search."}));
    put(st,"notice_error",Bool(false));
    true
}
pub(super) fn correct_web(st:&mut Json)->Option<Json>{
    if !available(st){return None;}
    let reply=recoverable_reply(st).ok()?;
    let (ranges,single)=scan(&reply,false);
    let search_only=!ranges.is_empty()&&ranges.iter().all(|span|!non_request_prose(&prose_words(&leading_prose(&reply,span.start)))&&parse(&reply[span.clone()]).is_ok_and(|request|
        search::standing(st,&request)&&harness::allowed_tool(st,&request).is_ok()&&validate_tool(&request).is_ok()));
    let read_correction=single.is_some_and(|request|
        ranges.first().is_some_and(|span|!non_request_prose(&prose_words(&leading_prose(&reply,span.start))))
        && web_operation::standing_read(st,&request)&&harness::allowed_tool(st,&request).is_ok()&&validate_tool(&request).is_ok());
    if !search_only&&!read_correction{return None;}
    let effect=correction(st).ok()?;
    put(st,"notice",s("Asking the model to correct its web request format…"));
    put(st,"notice_error",Bool(false));
    Some(effect)
}
pub(super) fn correction(st:&mut Json)->Result<Json>{
    if !available(st){return Err("No current reply is eligible for a format correction".into());}
    let p=get(st,"format_pending").clone();let index=number(&p,"index");
    let agent=if get(st,"task_run")==&Null{harness::active_agent(st)}else{get(get(st,"task_run"),"agent").clone()};
    if array(st,"profiles").get(index)!=Some(get(&p,"profile"))||get(st,"task_run")!=get(&p,"task")||agent!=*get(&p,"agent") {return Err("The original connection or task changed; no correction was sent".into());}
    let mut next=st.clone();put(&mut next,"format_correction_prepare",Bool(true));put(&mut next,"format_pending",Null);
    let mut c=chat(&next);let mut messages=array(&c,"messages");if let Some(last)=messages.last_mut(){put(last,"format_retry_used",Bool(true));}put(&mut c,"messages",Arr(messages));replace_chat(&mut next,c);
    put(&mut next,"dialog",Null);
    let effect=model_effect_at(&mut next,index)?;
    let bytes=super::super::mcp_schema::state_bytes(&next);let policy=super::super::resources::policy(get(&next,"device"),get(&next,"resources"),bytes);
    if bytes>6*1024*1024-8192||number(&policy,"response_bytes")<65536{return Err("Current saved-state or memory budget cannot admit a format correction; the raw response and correction option are retained".into());}
    *st=next;Ok(effect)
}
pub(super) fn messages(st:&Json,messages:&mut Vec<Json>){
    if !boolean(st,"format_correction_prepare"){return;}
    if get(st,"task_run")!=&Null{if let Some(last)=array(&chat(st),"messages").last(){messages.push(obj(vec![("role",s("assistant")),("content",get(last,"content").clone())]));}}
    messages.push(obj(vec![("role",s("user")),("content",s(FEEDBACK))]));
}
