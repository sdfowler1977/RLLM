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
    matches!(value,Obj(o) if o.len()==2 && matches!(o.get("tool"),Some(Str(name)) if harness::known_tool(name) || name == workspace_command::TOOL) && matches!(o.get("args"),Some(Obj(_))))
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
fn looks_tool_fence_lang(lang: &str) -> bool {
    lang.is_empty() || lang.starts_with("json") || lang == "tool" || lang == "tool_call" || lang == "javascript" || lang == "js"
}

fn empty_or_comma_json_body(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed == "{}" || trimmed == "[]" || trimmed == "null" {
        return true;
    }
    trimmed.chars().all(|c| matches!(c, ',' | '[' | ']' | '{' | '}' | ' ' | '\t' | '\r' | '\n'))
}

fn inline_fence_slice(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        let marker = bytes[i];
        if matches!(marker, b'`' | b'~') {
            let mut n = 0usize;
            while i + n < bytes.len() && bytes[i + n] == marker {
                n += 1;
            }
            if n >= 3 {
                let after = i + n;
                let rest = &line[after..];
                let needle: String = std::iter::repeat(marker as char).take(n).collect();
                if let Some(rel_end) = rest.rfind(&needle) {
                    let tail = &rest[rel_end + n..];
                    if tail.trim().is_empty() || tail.chars().all(|c| c.is_whitespace() || c == marker as char) {
                        let inner = rest[..rel_end].trim();
                        if let Some((first, body)) = inner.split_once(char::is_whitespace) {
                            if first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                                return Some((first, body.trim()));
                            }
                        }
                        return Some(("", inner));
                    }
                }
            }
            i += n;
            continue;
        }
        i += line[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    None
}

/// True when the reply looks like it meant to propose a tool but the body is
/// missing: an empty or whitespace-only fenced JSON block, an unclosed fence,
/// a comma-only JSON fence, or prose that announces a call followed by an empty fence.
pub(crate) fn incomplete_tool_attempt(reply:&str)->bool{
    let raw=reply;
    let lower=raw.to_ascii_lowercase();
    let mut fence_open=false;
    for line in raw.lines(){
        if !fence_open {
            if let Some((lang, body)) = inline_fence_slice(line) {
                let lang_lower = lang.to_ascii_lowercase();
                if looks_tool_fence_lang(&lang_lower) && empty_or_comma_json_body(body) {
                    return true;
                }
                continue;
            }
        }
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
                let full_line = raw.get(i..lang_end).unwrap_or("");
                if inline_fence_slice(full_line).is_some() {
                    i = lang_end.saturating_add(1);
                    continue;
                }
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
                    if looks_tool_fence_lang(&lang) && empty_or_comma_json_body(body) {
                        return true;
                    }
                    i=q.saturating_add(1); continue;
                }
            }
        }
        i+=1;
    }
    for line in raw.lines() {
        let lt = line.trim();
        if ((lt.starts_with('[') && lt.ends_with(']') && lt != "[]")
            || (lt.starts_with('{') && lt.ends_with('}') && lt.contains(',')))
            && empty_or_comma_json_body(lt)
        {
            return true;
        }
    }
    let trimmed=raw.trim();
    if !trimmed.is_empty() {
        if trimmed.chars().all(|c| c == ',' || c.is_whitespace()) {
            return true;
        }
        if ((trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed != "[]")
            || (trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains(',')))
            && empty_or_comma_json_body(trimmed)
        {
            return true;
        }
    }
    if trimmed.starts_with('{') && trimmed.contains("tool_calls") {
        if let Ok(value)=parse(trimmed) {
            if let Arr(items)=get(&value,"tool_calls") {
                if items.is_empty() || items.iter().all(|item| item==&Null) {
                    return true;
                }
            }
        } else if trimmed.contains("[,") || trimmed.contains(",,") {
            return true;
        }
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

fn starts_with_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    hb.len() >= nb.len() && hb[..nb.len()].iter().zip(nb).all(|(a, b)| a.to_ascii_lowercase() == *b)
}

fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return Some(0);
    }
    if hb.len() < nb.len() {
        return None;
    }
    for i in 0..=hb.len() - nb.len() {
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + nb.len())
            && hb[i..i + nb.len()].iter().zip(nb).all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return Some(i);
        }
    }
    None
}

fn truncate_summary_detail(value: &str, max_chars: usize) -> String {
    let collapsed: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx + 1 >= max_chars && collapsed.chars().count() > max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn is_valid_tool_ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn summarize_tool_call(tool: &str, args: &Json) -> String {
    let name = tool.trim();
    if name.is_empty() {
        return "Tool call".into();
    }
    if !is_valid_tool_ident(name) {
        if let Some(brace) = name.find('{') {
            let slice = &name[brace..];
            let end = object_end(slice.as_bytes(), 0);
            if slice.is_char_boundary(end) {
                if let Ok(parsed) = parse(&slice[..end]) {
                    if let Some(calls) = extract_json_tool_calls(&parsed) {
                        if let Some((inner_tool, inner_args)) = calls.into_iter().next() {
                            if is_valid_tool_ident(inner_tool.trim()) {
                                return summarize_tool_call(&inner_tool, &inner_args);
                            }
                        }
                    }
                }
            }
            if let Some(summary) = summarize_partial_json_tool_call(slice) {
                return summary;
            }
        }
        return "Tool call".into();
    }
    let detail_raw = if name == "rea" {
        let sub = text(args, "name");
        let action = text(args, "action");
        let path = text(args, "path");
        let target = text(args, "target");
        let primary = if !sub.trim().is_empty() {
            sub
        } else {
            action
        };
        let secondary = if !path.trim().is_empty() {
            path
        } else {
            target
        };
        match (primary.trim().is_empty(), secondary.trim().is_empty()) {
            (false, false) => format!("{}, {}", primary.trim(), secondary.trim()),
            (false, true) => primary.trim().to_string(),
            (true, false) => secondary.trim().to_string(),
            (true, true) => String::new(),
        }
    } else if name == "compare" {
        let left = text(args, "path");
        let right = text(args, "other");
        if !left.trim().is_empty() && !right.trim().is_empty() {
            format!("{} vs {}", left.trim(), right.trim())
        } else {
            left
        }
    } else {
        ["path", "command", "query", "url", "file", "name", "tool", "action", "task", "target", "package"]
            .iter()
            .map(|key| text(args, key))
            .find(|val| !val.trim().is_empty())
            .unwrap_or_default()
    };
    let clean_detail = if detail_raw.contains('<') || detail_raw.contains("{\"args\":") || detail_raw.contains("{\"tool\":") {
        let (stripped, _, found) = scan_and_strip_tool_markup(&detail_raw, false, true);
        if found { stripped } else { detail_raw }
    } else {
        detail_raw
    };
    let detail = truncate_summary_detail(&clean_detail, 80);
    if detail.is_empty() {
        format!("Tool call: {name}")
    } else {
        format!("Tool call: {name} ({detail})")
    }
}

fn parse_args_object(value: Option<&Json>) -> Json {
    match value {
        Some(Obj(_)) => value.cloned().unwrap_or(Null),
        Some(Str(raw)) if raw.trim().starts_with('{') => parse(raw.trim())
            .ok()
            .filter(|parsed| matches!(parsed, Obj(_)))
            .unwrap_or(Null),
        _ => Null,
    }
}

fn extract_single_json_tool_call(value: &Json) -> Option<(String, Json)> {
    let Obj(fields) = value else { return None; };
    if let Some(Str(tool_name)) = fields.get("tool") {
        let trimmed = tool_name.trim();
        if is_valid_tool_ident(trimmed) {
            if let Some(args_val) = fields
                .get("args")
                .or_else(|| fields.get("arguments"))
                .or_else(|| fields.get("params"))
                .or_else(|| fields.get("parameters"))
            {
                let valid_args = matches!(args_val, Obj(_))
                    || matches!(args_val, Str(raw) if raw.trim().starts_with('{'));
                let envelope_keys = fields.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "tool" | "args" | "arguments" | "params" | "parameters" | "id" | "type" | "call_id" | "task_chat_call"
                    )
                });
                if valid_args && (is_recognized_tool_name(trimmed) || envelope_keys) {
                    let args_obj = parse_args_object(Some(args_val));
                    if trimmed == "workspace" {
                        let inner_tool = text(&args_obj, "tool");
                        if is_valid_tool_ident(inner_tool.trim()) {
                            let inner_args = parse_args_object(args_obj.get("arguments_json").ok().or_else(|| args_obj.get("args").ok()));
                            return Some((inner_tool.trim().to_string(), inner_args));
                        }
                    }
                    return Some((trimmed.to_string(), args_obj));
                }
            } else if is_recognized_tool_name(trimmed)
                && fields.keys().any(|k| !matches!(k.as_str(), "tool" | "name" | "id" | "type"))
            {
                let mut flat = JsonObject::new();
                for (k, v) in fields {
                    if !matches!(k.as_str(), "tool" | "name" | "id" | "type") {
                        flat.insert(k.clone(), v.clone());
                    }
                }
                return Some((trimmed.to_string(), Obj(flat)));
            }
        }
    }
    if let Some(Str(fn_name)) = fields.get("name") {
        let trimmed = fn_name.trim();
        if is_valid_tool_ident(trimmed) {
            if let Some(args_val) = fields
                .get("arguments")
                .or_else(|| fields.get("args"))
                .or_else(|| fields.get("parameters"))
            {
                let valid_args = matches!(args_val, Obj(_))
                    || matches!(args_val, Str(raw) if raw.trim().starts_with('{'));
                let envelope_keys = fields.keys().all(|k| {
                    matches!(k.as_str(), "name" | "arguments" | "args" | "parameters" | "id" | "type" | "call_id")
                });
                if valid_args && (is_recognized_tool_name(trimmed) || envelope_keys) {
                    return Some((trimmed.to_string(), parse_args_object(Some(args_val))));
                }
            }
        }
    }
    if let Some(Obj(func)) = fields.get("function") {
        let is_func_type = fields.get("type").and_then(|v| v.text().ok()) == Some("function");
        if is_func_type || fields.len() <= 3 {
            return extract_single_json_tool_call(&Obj(func.clone()));
        }
    }
    if fields.len() == 1 {
        if let Some(inner_args @ Obj(_)) = fields.get("args") {
            if let Some(inner) = extract_single_json_tool_call(inner_args) {
                return Some(inner);
            }
        }
    }
    None
}

fn extract_json_tool_calls(value: &Json) -> Option<Vec<(String, Json)>> {
    match value {
        Arr(items) if !items.is_empty() => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(extract_single_json_tool_call(item)?);
            }
            Some(out)
        }
        Obj(fields) => {
            if let Some(Arr(items)) = fields.get("tool_calls") {
                if !items.is_empty() {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(extract_single_json_tool_call(item)?);
                    }
                    return Some(out);
                }
            }
            extract_single_json_tool_call(value).map(|call| vec![call])
        }
        _ => None,
    }
}

fn extract_json_string_field(slice: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(rel) = slice[pos..].find(&needle) {
        let after_key = &slice[pos + rel + needle.len()..];
        let after_ws = after_key.trim_start();
        if let Some(after_colon) = after_ws.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(rest) = val.strip_prefix('"') {
                let mut out = String::new();
                let mut esc = false;
                for ch in rest.chars() {
                    if esc {
                        match ch {
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            '\\' => out.push('\\'),
                            '"' => out.push('"'),
                            other => out.push(other),
                        }
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        break;
                    } else {
                        out.push(ch);
                    }
                    if out.len() >= 256 {
                        break;
                    }
                }
                if !out.trim().is_empty() {
                    return Some(out);
                }
            }
        }
        pos += rel + needle.len();
    }
    None
}

fn key_has_colon_after<'a>(inner: &'a str, key: &str) -> Option<&'a str> {
    let rest = inner.strip_prefix(key)?.trim_start();
    rest.strip_prefix(':').map(str::trim_start)
}

fn looks_like_truncated_json_tool_call(slice: &str, streaming: bool, at_end: bool) -> bool {
    let trimmed = slice.trim_start();
    let Some(inner) = trimmed.strip_prefix('{') else { return false; };
    let inner = inner.trim_start();
    if inner.is_empty() {
        return false;
    }
    if streaming && at_end && request_prefix(trimmed) {
        return true;
    }
    if let Some(after_colon) = key_has_colon_after(inner, "\"tool\"") {
        return at_end
            || after_colon.is_empty()
            || after_colon.starts_with('}')
            || slice.contains("\"args\"")
            || slice.contains("\"arguments\"")
            || slice.contains("\"command\"")
            || slice.contains("\"path\"")
            || find_xml_tool_start(slice).is_some();
    }
    if let Some(after_colon) = key_has_colon_after(inner, "\"args\"") {
        return at_end
            || after_colon.is_empty()
            || after_colon.starts_with('}')
            || slice.contains("\"tool\"")
            || find_xml_tool_start(slice).is_some();
    }
    if let Some(after_colon) = key_has_colon_after(inner, "\"name\"") {
        return slice.contains("\"arguments\"")
            || slice.contains("\"args\"")
            || (at_end && (after_colon.is_empty() || after_colon.starts_with('}')));
    }
    if let Some(after_colon) = key_has_colon_after(inner, "\"arguments\"") {
        return at_end
            || after_colon.is_empty()
            || after_colon.starts_with('}')
            || slice.contains("\"name\"")
            || slice.contains("\"tool\"")
            || find_xml_tool_start(slice).is_some();
    }
    if inner.starts_with("\"tool\"") || inner.starts_with("\"args\"") || inner.starts_with("\"arguments\"") {
        return at_end;
    }
    false
}

fn summarize_partial_json_tool_call(slice: &str) -> Option<String> {
    if let Some(name) = extract_json_string_field(slice, "tool")
        .or_else(|| extract_json_string_field(slice, "name"))
    {
        if is_valid_tool_ident(name.trim()) {
            let mut args = JsonObject::new();
            for key in ["path", "command", "query", "url", "action", "target"] {
                if let Some(val) = extract_json_string_field(slice, key) {
                    args.insert(key.to_string(), s(&val));
                }
            }
            return Some(summarize_tool_call(&name, &Obj(args)));
        }
    }
    if let Some(xml_off) = find_xml_tool_start(slice) {
        if let Some(summary) = summarize_xml_tool_block(&slice[xml_off..]).into_iter().next() {
            return Some(summary);
        }
    }
    None
}

fn extract_xml_param_value(block: &str, key: &str) -> Option<String> {
    let tag1 = format!("<parameter={key}>");
    if let Some(start) = find_ascii_ci(block, &tag1) {
        let rest = &block[start + tag1.len()..];
        let val = match find_ascii_ci(rest, "</parameter>") {
            Some(end) => &rest[..end],
            None => rest.split('<').next().unwrap_or(rest),
        };
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let tag2 = format!("name=\"{key}\"");
    if let Some(start) = find_ascii_ci(block, &tag2) {
        let rest = &block[start + tag2.len()..];
        if let Some(gt) = rest.find('>') {
            let body = &rest[gt + 1..];
            let val = match find_ascii_ci(body, "</parameter>") {
                Some(end) => &body[..end],
                None => body.split('<').next().unwrap_or(body),
            };
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn xml_tool_open_tag(rest: &str) -> Option<&'static str> {
    if !rest.starts_with('<') {
        return None;
    }
    if starts_with_ascii_ci(rest, "<tool_call>")
        || starts_with_ascii_ci(rest, "<tool_call ")
        || starts_with_ascii_ci(rest, "<tool_call\r")
        || starts_with_ascii_ci(rest, "<tool_call\n")
        || (rest.len() == "<tool_call".len() && starts_with_ascii_ci(rest, "<tool_call"))
    {
        return Some("</tool_call>");
    }
    if starts_with_ascii_ci(rest, "<tool_calls>")
        || starts_with_ascii_ci(rest, "<tool_calls ")
        || starts_with_ascii_ci(rest, "<tool_calls\r")
        || starts_with_ascii_ci(rest, "<tool_calls\n")
        || (rest.len() == "<tool_calls".len() && starts_with_ascii_ci(rest, "<tool_calls"))
    {
        return Some("</tool_calls>");
    }
    if starts_with_ascii_ci(rest, "<minimax:tool_call>")
        || (rest.len() == "<minimax:tool_call".len() && starts_with_ascii_ci(rest, "<minimax:tool_call"))
    {
        return Some("</minimax:tool_call>");
    }
    if starts_with_ascii_ci(rest, "<invoke ") || starts_with_ascii_ci(rest, "<invoke>") {
        return Some("</invoke>");
    }
    if starts_with_ascii_ci(rest, "<function=") {
        return Some("</function>");
    }
    if starts_with_ascii_ci(rest, "<parameter=") {
        return Some("</parameter>");
    }
    None
}

fn stray_xml_tool_close_len(rest: &str) -> Option<usize> {
    if !rest.starts_with("</") {
        return None;
    }
    const BASES: &[&str] = &[
        "</tool_call",
        "</tool_calls",
        "</minimax:tool_call",
        "</function",
        "</invoke",
        "</parameter",
    ];
    for base in BASES {
        if starts_with_ascii_ci(rest, base) {
            let after = rest.as_bytes().get(base.len()).copied();
            if after == Some(b'>') {
                return Some(base.len() + 1);
            }
            if after.is_none()
                || after.is_some_and(|c| c.is_ascii_whitespace() || matches!(c, b'<' | b'}' | b']' | b'`'))
            {
                return Some(base.len());
            }
        }
    }
    None
}

fn find_xml_tool_start(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'<' && xml_tool_open_tag(&text[i..]).is_some() {
            return Some(i);
        }
        i += text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    None
}

fn starts_with_tool_markup(text: &str, streaming: bool) -> bool {
    let t = text.trim_start();
    if t.is_empty() {
        return false;
    }
    if xml_tool_open_tag(t).is_some() || stray_xml_tool_close_len(t).is_some() {
        return true;
    }
    if t.starts_with('{') || t.starts_with('[') {
        let end = object_end(t.as_bytes(), 0);
        if t.is_char_boundary(end) {
            let slice = &t[..end];
            match parse(slice) {
                Ok(parsed) => return extract_json_tool_calls(&parsed).is_some(),
                Err(_) => return looks_like_truncated_json_tool_call(slice, streaming, t[end..].trim().is_empty()),
            }
        }
    }
    false
}

fn summarize_xml_tool_block(block: &str) -> Vec<String> {
    let trimmed = block.trim();
    if let Some((name, fields)) = function_tag_proposal(trimmed) {
        if is_valid_tool_ident(name) {
            return vec![summarize_tool_call(name, &Obj(fields))];
        }
    }
    if starts_with_ascii_ci(trimmed, "<function=") {
        let wrapped = format!("<tool_call>{trimmed}</tool_call>");
        if let Some((name, fields)) = function_tag_proposal(&wrapped) {
            if is_valid_tool_ident(name) {
                return vec![summarize_tool_call(name, &Obj(fields))];
            }
        }
    }
    if let Some(calls) = task_text_calls(trimmed) {
        let valid: Vec<String> = calls
            .iter()
            .filter(|call| {
                get(call, "task_text_error") == &Null && is_valid_tool_ident(text(call, "tool").trim())
            })
            .map(|call| summarize_tool_call(&text(call, "tool"), get(call, "args")))
            .collect();
        if !valid.is_empty() {
            return valid;
        }
    }
    if let Some(pos) = find_ascii_ci(trimmed, "<function=") {
        let after = &trimmed[pos + "<function=".len()..];
        let after_trim = after.trim_start();
        if after_trim.starts_with('{') {
            let end = object_end(after_trim.as_bytes(), 0);
            if after_trim.is_char_boundary(end) {
                if let Ok(parsed) = parse(&after_trim[..end]) {
                    if let Some(calls) = extract_json_tool_calls(&parsed) {
                        return calls
                            .into_iter()
                            .map(|(tool, args)| summarize_tool_call(&tool, &args))
                            .collect();
                    }
                }
            }
            if let Some(summary) = summarize_partial_json_tool_call(after_trim) {
                return vec![summary];
            }
        }
        let name: String = after_trim
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '-' | '.' | ':'))
            .collect();
        if is_valid_tool_ident(&name) {
            let mut args = JsonObject::new();
            for key in ["path", "command", "query", "url", "action", "name", "target"] {
                if let Some(val) = extract_xml_param_value(after_trim, key) {
                    args.insert(key.to_string(), s(&val));
                }
            }
            return vec![summarize_tool_call(&name, &Obj(args))];
        }
    }
    if let Some(pos) = find_ascii_ci(trimmed, "<invoke") {
        let after = &trimmed[pos + "<invoke".len()..];
        if let Some((tag, body)) = after.split_once('>') {
            if let Some(name) = task_xml_attribute(tag, "name") {
                if is_valid_tool_ident(name.trim()) {
                    let args = task_xml_args(body).unwrap_or_else(|_| obj(vec![]));
                    return vec![summarize_tool_call(&name, &args)];
                }
            }
        }
    }
    if let Some(brace) = trimmed.find('{') {
        let slice = &trimmed[brace..];
        let end = object_end(slice.as_bytes(), 0);
        if slice.is_char_boundary(end) {
            if let Ok(parsed) = parse(&slice[..end]) {
                if let Some(calls) = extract_json_tool_calls(&parsed) {
                    return calls
                        .into_iter()
                        .map(|(tool, args)| summarize_tool_call(&tool, &args))
                        .collect();
                }
            }
        }
        if let Some(summary) = summarize_partial_json_tool_call(slice) {
            return vec![summary];
        }
    }
    Vec::new()
}

fn consume_optional_closers(text: &str, mut pos: usize) -> usize {
    loop {
        let rest = &text[pos..];
        let ws = rest.len() - rest.trim_start().len();
        let after = &text[pos + ws..];
        if let Some(len) = stray_xml_tool_close_len(after) {
            pos += ws + len;
        } else {
            break;
        }
    }
    pos
}

fn consume_xml_tool_block_at(visible: &str, xml_abs: usize) -> (usize, Vec<String>) {
    let rest = &visible[xml_abs..];
    let end = match xml_tool_open_tag(rest).and_then(|close_tag| find_ascii_ci(rest, close_tag).map(|rel| (rel, close_tag.len()))) {
        Some((rel, close_len)) => consume_optional_closers(visible, xml_abs + rel + close_len),
        None => visible.len(),
    };
    (end, summarize_xml_tool_block(&visible[xml_abs..end]))
}

fn consume_optional_closing_fence_line(visible: &str, pos: usize, marker: u8, n: usize) -> usize {
    let b = visible.as_bytes();
    let mut p = pos;
    while p < b.len() && matches!(b[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    if p >= b.len() {
        return pos;
    }
    let le = b[p..].iter().position(|c| *c == b'\n').map(|off| p + off).unwrap_or(b.len());
    let mut qn = 0usize;
    while p + qn < le && b[p + qn] == marker {
        qn += 1;
    }
    if qn >= n && b[p + qn..le].iter().all(u8::is_ascii_whitespace) {
        if le < b.len() { le + 1 } else { b.len() }
    } else {
        pos
    }
}

fn try_strip_fence(
    visible: &str,
    fence_start: usize,
    marker: u8,
    n: usize,
    at_line_start: bool,
    out_so_far: &str,
    streaming: bool,
    strip_fenced_calls: bool,
) -> Option<(usize, Vec<String>)> {
    let b = visible.as_bytes();
    let open_line_end = b[fence_start..].iter().position(|c| *c == b'\n').map(|off| fence_start + off).unwrap_or(b.len());

    // 1. Single-line fence on the opening line (e.g. ```json []```<tool_call>...).
    let mut scan_pos = fence_start + n;
    while scan_pos + n <= open_line_end {
        if b[scan_pos] == marker {
            let mut run = 0usize;
            while scan_pos + run < open_line_end && b[scan_pos + run] == marker {
                run += 1;
            }
            if run >= n {
                let inner_raw = visible[fence_start + n..scan_pos].trim();
                let (lang, body) = match inner_raw.split_once(char::is_whitespace) {
                    Some((first, rest))
                        if first.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+')) =>
                    {
                        (first.to_ascii_lowercase(), rest.trim())
                    }
                    _ => (String::new(), inner_raw),
                };
                let close_end = scan_pos + run;
                let after_inline = &visible[close_end..];
                let explicit_tool_lang = matches!(lang.as_str(), "tool" | "tool_call" | "tool_calls");
                let only_fence = out_so_far.trim().is_empty() && after_inline.trim().is_empty();
                if looks_tool_fence_lang(&lang)
                    && empty_or_comma_json_body(body)
                    && starts_with_tool_markup(after_inline, streaming)
                {
                    return Some((close_end, Vec::new()));
                }
                if let Some(xml_off) = find_xml_tool_start(body) {
                    let prefix = body[..xml_off].trim();
                    if prefix.is_empty() || (looks_tool_fence_lang(&lang) && empty_or_comma_json_body(prefix)) {
                        let (_, summaries, _) = scan_and_strip_tool_markup(&body[xml_off..], streaming, true);
                        return Some((close_end, summaries));
                    }
                }
                if strip_fenced_calls || only_fence || explicit_tool_lang || starts_with_tool_markup(after_inline, streaming) {
                    if let Ok(parsed) = parse(body) {
                        if let Some(calls) = extract_json_tool_calls(&parsed) {
                            let summaries = calls
                                .into_iter()
                                .map(|(tool, args)| summarize_tool_call(&tool, &args))
                                .collect();
                            return Some((close_end, summaries));
                        }
                    }
                }
                if looks_tool_fence_lang(&lang)
                    && parse(body).is_err()
                    && looks_like_truncated_json_tool_call(body, streaming, true)
                {
                    return Some((close_end, summarize_partial_json_tool_call(body).into_iter().collect()));
                }
                return None;
            }
            scan_pos += run;
            continue;
        }
        scan_pos += 1;
    }

    // 2. Multi-line fence starting with optional language info string.
    let lang = visible[fence_start + n..open_line_end].trim().to_ascii_lowercase();
    if !at_line_start
        && (lang.len() > 24 || !lang.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+')))
    {
        return None;
    }
    let body_start = if open_line_end < b.len() { open_line_end + 1 } else { b.len() };
    let mut q = body_start;
    let mut close_body_end: Option<usize> = None;
    let mut after_close = b.len();

    while q < b.len() {
        let ls = q;
        let le = b[q..].iter().position(|c| *c == b'\n').map(|off| q + off).unwrap_or(b.len());
        let mut qp = ls;
        while qp < le && matches!(b[qp], b' ' | b'\t') {
            qp += 1;
        }
        let mut qn = 0usize;
        while qp + qn < le && b[qp + qn] == marker {
            qn += 1;
        }
        if qn >= n {
            let tail = &visible[qp + qn..le];
            if tail.bytes().all(|c| c.is_ascii_whitespace()) {
                close_body_end = Some(ls);
                after_close = if le < b.len() { le + 1 } else { b.len() };
                break;
            }
            if starts_with_tool_markup(tail, streaming) {
                close_body_end = Some(ls);
                after_close = qp + qn;
                break;
            }
        }
        if looks_tool_fence_lang(&lang) {
            // Handle same-line empty JSON + closing fence + tool markup (e.g. []```<tool_call>).
            let mut mp = ls;
            let mut found_same_line_close = false;
            while mp + n <= le {
                if b[mp] == marker {
                    let mut run = 0usize;
                    while mp + run < le && b[mp + run] == marker {
                        run += 1;
                    }
                    if run >= n {
                        let before_m = visible[body_start..mp].trim();
                        let after_m = &visible[mp + run..le];
                        if empty_or_comma_json_body(before_m)
                            && (after_m.trim().is_empty() || starts_with_tool_markup(after_m, streaming))
                        {
                            close_body_end = Some(mp);
                            after_close = if after_m.trim().is_empty() {
                                if le < b.len() { le + 1 } else { b.len() }
                            } else {
                                mp + run
                            };
                            found_same_line_close = true;
                            break;
                        }
                    }
                    mp += run;
                    continue;
                }
                mp += 1;
            }
            if found_same_line_close {
                break;
            }
            // If an XML tool call starts right after empty/[] JSON inside this fence, consume
            // the XML block directly so backticks inside <parameter=content> cannot split it.
            if let Some(xml_rel) = find_xml_tool_start(&visible[ls..le]) {
                let xml_abs = ls + xml_rel;
                let prefix = visible[body_start..xml_abs].trim();
                if prefix.is_empty() || empty_or_comma_json_body(prefix) {
                    let (xml_end, summaries) = consume_xml_tool_block_at(visible, xml_abs);
                    let final_end = consume_optional_closing_fence_line(visible, xml_end, marker, n);
                    return Some((final_end, summaries));
                }
            }
        }
        q = if le < b.len() { le + 1 } else { b.len() };
    }

    let explicit_tool_lang = matches!(lang.as_str(), "tool" | "tool_call" | "tool_calls");
    if let Some(body_end) = close_body_end {
        let body = visible[body_start..body_end].trim();
        let after_fence = &visible[after_close..];
        let only_fence = out_so_far.trim().is_empty() && after_fence.trim().is_empty();
        if looks_tool_fence_lang(&lang)
            && empty_or_comma_json_body(body)
            && starts_with_tool_markup(after_fence, streaming)
        {
            return Some((after_close, Vec::new()));
        }
        if let Some(xml_off) = find_xml_tool_start(body) {
            let prefix = body[..xml_off].trim();
            if prefix.is_empty() || (looks_tool_fence_lang(&lang) && empty_or_comma_json_body(prefix)) {
                let (_, summaries, _) = scan_and_strip_tool_markup(&body[xml_off..], streaming, true);
                return Some((after_close, summaries));
            }
        }
        if strip_fenced_calls || only_fence || explicit_tool_lang || starts_with_tool_markup(after_fence, streaming) {
            if let Ok(parsed) = parse(body) {
                if let Some(calls) = extract_json_tool_calls(&parsed) {
                    let summaries = calls
                        .into_iter()
                        .map(|(tool, args)| summarize_tool_call(&tool, &args))
                        .collect();
                    return Some((after_close, summaries));
                }
            }
        }
        if (looks_tool_fence_lang(&lang) || explicit_tool_lang)
            && parse(body).is_err()
            && looks_like_truncated_json_tool_call(body, streaming, true)
        {
            return Some((after_close, summarize_partial_json_tool_call(body).into_iter().collect()));
        }
        return None;
    }

    // Unclosed fence at EOF.
    let body = visible[body_start..].trim();
    if let Some(xml_rel) = find_xml_tool_start(&visible[body_start..]) {
        let xml_abs = body_start + xml_rel;
        let prefix = visible[body_start..xml_abs].trim();
        if prefix.is_empty() || (looks_tool_fence_lang(&lang) && empty_or_comma_json_body(prefix)) {
            let (xml_end, summaries) = consume_xml_tool_block_at(visible, xml_abs);
            return Some((xml_end, summaries));
        }
    }
    if looks_tool_fence_lang(&lang) || explicit_tool_lang {
        if let Ok(parsed) = parse(body) {
            if let Some(calls) = extract_json_tool_calls(&parsed) {
                let summaries = calls
                    .into_iter()
                    .map(|(tool, args)| summarize_tool_call(&tool, &args))
                    .collect();
                return Some((b.len(), summaries));
            }
        } else if looks_like_truncated_json_tool_call(body, streaming, true) {
            return Some((b.len(), summarize_partial_json_tool_call(body).into_iter().collect()));
        }
    }
    None
}

fn collapse_blank_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blanks = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blanks += 1;
            if blanks <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blanks = 0;
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
    }
    out.trim().to_string()
}

fn scan_and_strip_tool_markup(visible: &str, streaming: bool, strip_fenced_calls: bool) -> (String, Vec<String>, bool) {
    let b = visible.as_bytes();
    let mut out = String::with_capacity(visible.len());
    let mut summaries: Vec<String> = Vec::new();
    let mut found_markup = false;
    let mut in_fence: Option<(u8, usize)> = None;
    let mut i = 0usize;
    while i < b.len() {
        if i == 0 || b[i - 1] == b'\n' {
            let line_end = b[i..].iter().position(|c| *c == b'\n').map(|p| i + p).unwrap_or(b.len());
            let mut p = i;
            while p < line_end && matches!(b[p], b' ' | b'\t') {
                p += 1;
            }
            let marker = if p < line_end { b[p] } else { 0 };
            let mut n = 0usize;
            while p + n < line_end && b[p + n] == marker {
                n += 1;
            }
            if let Some((ch, count)) = in_fence {
                if marker == ch && n >= count {
                    let tail = &visible[p + n..line_end];
                    if tail.bytes().all(|c| c.is_ascii_whitespace()) {
                        in_fence = None;
                        let next = if line_end < b.len() { line_end + 1 } else { b.len() };
                        out.push_str(&visible[i..next]);
                        i = next;
                        continue;
                    }
                    if starts_with_tool_markup(tail, streaming) {
                        in_fence = None;
                        out.push_str(&visible[i..p + n]);
                        out.push('\n');
                        i = p + n;
                        continue;
                    }
                }
                let next = if line_end < b.len() { line_end + 1 } else { b.len() };
                out.push_str(&visible[i..next]);
                i = next;
                continue;
            }
            if matches!(marker, b'`' | b'~') && n >= 3 {
                if let Some((next_pos, fence_summaries)) = try_strip_fence(
                    visible,
                    p,
                    marker,
                    n,
                    true,
                    &out,
                    streaming,
                    strip_fenced_calls,
                ) {
                    summaries.extend(fence_summaries);
                    found_markup = true;
                    i = next_pos;
                    continue;
                }
                in_fence = Some((marker, n));
                let next = if line_end < b.len() { line_end + 1 } else { b.len() };
                out.push_str(&visible[i..next]);
                i = next;
                continue;
            }
        }
        if in_fence.is_some() {
            let line_end = b[i..].iter().position(|c| *c == b'\n').map(|p| i + p).unwrap_or(b.len());
            let next = if line_end < b.len() { line_end + 1 } else { b.len() };
            out.push_str(&visible[i..next]);
            i = next;
            continue;
        }
        if matches!(b[i], b'`' | b'~') {
            let marker = b[i];
            let start = i;
            while i < b.len() && b[i] == marker {
                i += 1;
            }
            let count = i - start;
            if count >= 3 {
                if let Some((next_pos, fence_summaries)) = try_strip_fence(
                    visible,
                    start,
                    marker,
                    count,
                    false,
                    &out,
                    streaming,
                    strip_fenced_calls,
                ) {
                    summaries.extend(fence_summaries);
                    found_markup = true;
                    i = next_pos;
                    continue;
                }
            }
            if marker == b'`' {
                let mut p = i;
                let mut found = None;
                while p < b.len() {
                    if b[p] == b'`' {
                        let q = p;
                        while p < b.len() && b[p] == b'`' {
                            p += 1;
                        }
                        if p - q == count {
                            found = Some(p);
                            break;
                        }
                    } else {
                        p += 1;
                    }
                }
                if let Some(end) = found {
                    out.push_str(&visible[start..end]);
                    i = end;
                } else {
                    out.push_str(&visible[start..i]);
                }
            } else {
                out.push_str(&visible[start..i]);
            }
            continue;
        }
        let rest = &visible[i..];
        if b[i] == b'<' {
            if xml_tool_open_tag(rest).is_some() {
                let (end, block_summaries) = consume_xml_tool_block_at(visible, i);
                summaries.extend(block_summaries);
                found_markup = true;
                i = end;
                continue;
            }
            if let Some(close_len) = stray_xml_tool_close_len(rest) {
                found_markup = true;
                i += close_len;
                continue;
            }
            if streaming {
                let partial_open = [
                    "<tool_call>",
                    "<tool_calls>",
                    "<minimax:tool_call>",
                    "<function=",
                    "<parameter=",
                    "<invoke ",
                    "<invoke>",
                ]
                .iter()
                .any(|tag| tag.len() > rest.len() && starts_with_ascii_ci(tag, &rest.to_ascii_lowercase()));
                if partial_open {
                    found_markup = true;
                    break;
                }
            }
        }
        if rest.starts_with("]<]minimax[>[") {
            let end = rest.find('\n').map(|p| i + p + 1).unwrap_or(b.len());
            found_markup = true;
            i = end;
            continue;
        }
        if matches!(b[i], b'{' | b'[') {
            let end = object_end(b, i);
            if visible.is_char_boundary(end) {
                let slice = &visible[i..end];
                let at_end = visible[end..].trim().is_empty();
                match parse(slice) {
                    Ok(parsed) => {
                        if let Some(calls) = extract_json_tool_calls(&parsed) {
                            for (tool, args) in calls {
                                summaries.push(summarize_tool_call(&tool, &args));
                            }
                            found_markup = true;
                            i = end;
                            continue;
                        }
                    }
                    Err(_) if looks_like_truncated_json_tool_call(slice, streaming, at_end) => {
                        if let Some(summary) = summarize_partial_json_tool_call(slice) {
                            summaries.push(summary);
                        }
                        found_markup = true;
                        i = end;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        let Some(ch) = rest.chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    (collapse_blank_lines(&out), summaries, found_markup)
}

fn sanitize_scan(visible: &str, streaming: bool, strip_fenced_calls: bool) -> (String, Vec<String>, bool) {
    let mut current = visible.to_string();
    let mut all_summaries = Vec::new();
    let mut any_markup = false;
    for _ in 0..4 {
        let (next_prose, summaries, found) = scan_and_strip_tool_markup(&current, streaming, strip_fenced_calls);
        if !found {
            break;
        }
        any_markup = true;
        all_summaries.extend(summaries);
        if next_prose == current {
            break;
        }
        current = next_prose;
    }
    (current, all_summaries, any_markup)
}

/// Sanitize assistant message content at UI render time without mutating stored
/// state.bin history. Strips raw XML tool-call blocks (including partial/unclosed
/// blocks) and raw JSON tool-call payloads, preserving human-readable prose or
/// replacing pure tool-call messages with a clean concise summary.
pub(super) fn sanitize_assistant_ui(raw: &str, streaming: bool, interrupted: bool) -> String {
    let projection = reasoning_text::project(raw, streaming);
    if (projection.hidden || projection.pending) && projection.text.trim().is_empty() {
        return if streaming {
            "Thinking…".into()
        } else {
            "No final answer returned".into()
        };
    }
    let visible = projection.text;
    let (prose, summaries, found_markup) = sanitize_scan(visible, streaming, false);
    if !found_markup {
        return visible.to_string();
    }
    let dangling_tool_label = matches!(prose.trim().to_ascii_lowercase().as_str(), "tool call:" | "tool call");
    if !prose.is_empty() && !dangling_tool_label {
        return prose;
    }
    if !summaries.is_empty() {
        return summaries.join("\n");
    }
    if streaming {
        "Preparing a tool request…".into()
    } else if interrupted {
        "Tool request interrupted. Tap for details.".into()
    } else {
        "Tool call".into()
    }
}

/// Extract only human-readable intro prose from an incoming assistant reply that
/// carries a parsed tool call, so raw XML or JSON tool-call markup is never
/// stored as a plain assistant chat bubble.
pub(super) fn strip_tool_markup_prose(raw: &str) -> String {
    let projection = reasoning_text::project(raw, false);
    if (projection.hidden || projection.pending) && projection.text.trim().is_empty() {
        return String::new();
    }
    let (prose, _, _) = sanitize_scan(projection.text, false, true);
    prose
}

fn without_requests(raw:&str,ranges:Vec<std::ops::Range<usize>>)->String{
    let mut visible=raw.to_owned();
    for range in ranges.into_iter().rev(){visible.replace_range(range,"");}
    visible
}
pub(super) fn display(message:&Json)->String {
    if boolean(message,"embedded_tool_json") {
        let raw=text(message,"content");
        let visible=without_requests(&raw,scan(&raw,false).0);
        let prose=strip_tool_markup_prose(&visible);
        let status=if boolean(message,"recovered_search"){"Search request recovered. Tap for details."}else if boolean(message,"recovered_page"){"Page request recovered. Tap for details."}else if boolean(message,"format_retry_used"){"The model used an unsupported request format. Tap for response details."}else{"The model used an unsupported request format. Tap to review the request or ask for a correction."};
        if prose.trim().is_empty(){status.into()}else{format!("{}\n\n{status}",prose.trim())}
    }else{"The model returned unsupported tool-call markup. This markup does not execute a tool. Tap this message to inspect the raw response. Use Conversation actions → Regenerate reply in new branch to retry.".into()}
}
pub(super) fn preview(message:&Json)->String{
    let raw=text(message,"content");
    let streaming=boolean(message,"streaming");
    let interrupted=boolean(message,"interrupted");
    if streaming||interrupted{
        if let Some((intro, _)) = web_tag_start(&raw) {
            let clean_intro = sanitize_assistant_ui(intro, streaming, interrupted);
            if !clean_intro.trim().is_empty() { return clean_intro; }
            return if streaming { "Preparing a web request…".into() } else { "Web request interrupted. Tap for details.".into() };
        }
    }
    sanitize_assistant_ui(&raw, streaming, interrupted)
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
