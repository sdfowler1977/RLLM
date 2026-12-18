use super::{Json, Json::*, Result};

pub(super) const VERSIONS: &[&str] = &["2025-03-26", "2025-06-18", "2025-11-25"];
pub(super) const PREFERRED: &str = "2025-11-25";
fn modern(version: &str) -> bool { matches!(version, "2025-06-18" | "2025-11-25") }

const CATALOG_LIMIT: usize = 65536;
const PAGE_LIMIT: usize = 1024;

// Android persistence quotes slashes and has short backspace/form-feed escapes.
// Non-integral numbers reserve space for platform number normalization.
pub(super) fn text_cost(c: char) -> usize {
    if matches!(c,'"'|'\\'|'/'|'\n'|'\r'|'\t'|'\u{8}'|'\u{c}') {2}
    else if c<' ' {6} else {c.len_utf8()}
}
fn quoted_bytes(value: &str) -> usize {value.chars().fold(2usize,|n,c|n.saturating_add(text_cost(c)))}
pub(super) fn state_bytes(value: &Json) -> usize {
    match value {
        Null=>4, Bool(v)=>if *v {4}else{5}, Str(v)=>quoted_bytes(v),
        Num(v)=>if !v.contains(['.','e','E'])&&v.parse::<i64>().is_ok(){v.len()}else{v.len().saturating_add(2).max(32)},
        Arr(items)=>items.iter().fold(2usize.saturating_add(items.len().saturating_sub(1)),|n,v|n.saturating_add(state_bytes(v))),
        Obj(items)=>items.iter().fold(2usize.saturating_add(items.len().saturating_sub(1)),|n,(k,v)|n.saturating_add(quoted_bytes(k)).saturating_add(1).saturating_add(state_bytes(v)))
    }
}

// The renderer owns one bounded string; untrusted schemas never fetch references.
// Overflow keeps walking every schema so a later invalid tool still fails closed.
struct CatalogText { text: String, overflow: bool }
impl CatalogText {
    fn push(&mut self, value: &str) -> Result<()> {
        if self.overflow { return Ok(()); }
        if value.len() > CATALOG_LIMIT.saturating_sub(self.text.len()) {
            self.overflow = true;
            return Ok(());
        }
        self.text.push_str(value); Ok(())
    }
    fn quoted(&mut self, value: &str) -> Result<()> {
        self.push("\"")?;
        for c in value.chars() {
            match c {
                '"' => self.push("\\\"")?, '\\' => self.push("\\\\")?,
                '\n' => self.push("\\n")?, '\r' => self.push("\\r")?, '\t' => self.push("\\t")?,
                c if c < ' ' => self.push(&format!("\\u{:04x}", c as u32))?,
                c => { let mut bytes=[0;4]; self.push(c.encode_utf8(&mut bytes))?; }
            }
        }
        self.push("\"")
    }
    fn json(&mut self, value: &Json, depth: usize) -> Result<()> {
        if depth > 64 { return Err("MCP schema nesting exceeds limit".into()); }
        match value {
            Null => self.push("null"), Bool(v) => self.push(if *v {"true"} else {"false"}),
            Num(v) => self.push(v), Str(v) => self.quoted(v),
            Arr(items) => {
                self.push("[")?;
                for (i,item) in items.iter().enumerate() { if i!=0 {self.push(",")?;} self.json(item,depth+1)?; }
                self.push("]")
            }
            Obj(items) => {
                self.push("{")?;
                for (i,(key,item)) in items.iter().enumerate() {
                    if i!=0 {self.push(",")?;} self.quoted(key)?; self.push(":")?; self.json(item,depth+1)?;
                }
                self.push("}")
            }
        }
    }
}

fn shape(value: &Json) -> Result<()> {
    let Obj(fields)=value else {return Err("MCP tool schema must be an object".into());};
    if fields.get("type")!=Some(&Str("object".into())) {return Err("MCP tool schema type must be object".into());}
    if let Some(properties)=fields.get("properties") {
        let Obj(properties)=properties else {return Err("MCP schema properties must be an object".into());};
        if properties.values().any(|v|!matches!(v,Obj(_))) {return Err("MCP schema property definitions must be objects".into());}
    }
    if let Some(required)=fields.get("required") {
        let Arr(required)=required else {return Err("MCP schema required must be a string array".into());};
        if required.iter().any(|v|!matches!(v,Str(_))) {return Err("MCP schema required entries must be strings".into());}
    }
    Ok(())
}

pub(super) const STALE_ERROR_TOKEN: &str = "REA-WORKSHOP-STALE";

pub(super) struct Catalog {
    pub text: String,
    pub cursors: Vec<Json>,
    pub next: Option<String>,
    pub has_discover_tools: bool,
    pub revision: Option<String>,
}

pub(super) fn is_stale_error(text: &str) -> bool {
    text.contains(STALE_ERROR_TOKEN)
}

pub(super) fn catalog_revision(value: &Json) -> Option<String> {
    let Obj(fields) = value else { return None; };
    for key in ["revision", "catalog_revision"] {
        if let Some(Str(v)) = fields.get(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() && trimmed.len() <= 256 && !trimmed.chars().any(char::is_control) {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(Obj(meta_fields)) = fields.get("_meta") {
        for key in ["revision", "catalog_revision"] {
            if let Some(Str(v)) = meta_fields.get(key) {
                let trimmed = v.trim();
                if !trimmed.is_empty() && trimmed.len() <= 256 && !trimmed.chars().any(char::is_control) {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

pub(super) fn discover_tools_arguments(args: &Json) -> Json {
    let source = match args {
        Obj(fields) => match fields.get("arguments") {
            Some(Obj(_)) => fields.get("arguments").unwrap(),
            _ => args,
        },
        _ => return super::obj(vec![]),
    };
    let Obj(fields) = source else { return super::obj(vec![]); };
    let mut out = Vec::new();
    if let Some(Str(q)) = fields.get("query") {
        if !q.trim().is_empty() {
            out.push(("query", super::s(q.trim())));
        }
    }
    if let Some(Str(c)) = fields.get("category") {
        if !c.trim().is_empty() {
            out.push(("category", super::s(c.trim())));
        }
    }
    if let Some(Num(n)) = fields.get("limit") {
        if let Ok(limit) = n.parse::<u32>() {
            if limit > 0 {
                out.push(("limit", Num(limit.to_string())));
            }
        }
    }
    if let Some(Bool(inc)) = fields.get("include_schema") {
        out.push(("include_schema", Bool(*inc)));
    }
    super::obj(out)
}

fn validate_discovered_tool(tool: &Json) -> Option<Json> {
    let Obj(fields) = tool else { return None; };
    let name = tool.get("name").ok()?.text().ok()?;
    if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return None;
    }
    let description = match fields.get("description") {
        Some(Str(v)) => Str(v.clone()),
        Some(_) => return None,
        None => super::s(""),
    };
    let input = match fields.get("inputSchema") {
        Some(schema) => {
            shape(schema).ok()?;
            schema.clone()
        }
        None => return None,
    };
    Some(super::obj(vec![
        ("name", super::s(name)),
        ("description", description),
        ("inputSchema", input),
    ]))
}

fn collect_discovered_from_obj(value: &Json, out: &mut Vec<Json>, rev: &mut Option<String>) {
    if rev.is_none() {
        *rev = catalog_revision(value);
    }
    let Obj(fields) = value else { return; };
    if let Some(Arr(tools)) = fields.get("tools") {
        for tool in tools {
            if let Some(valid) = validate_discovered_tool(tool) {
                out.push(valid);
            }
        }
    }
    if let Some(structured) = fields.get("structuredContent") {
        if rev.is_none() {
            *rev = catalog_revision(structured);
        }
        if let Obj(sfields) = structured {
            if let Some(Arr(tools)) = sfields.get("tools") {
                for tool in tools {
                    if let Some(valid) = validate_discovered_tool(tool) {
                        out.push(valid);
                    }
                }
            }
        }
    }
    if let Some(Arr(content)) = fields.get("content") {
        for item in content {
            if let Ok(text) = item.get("text").and_then(|v| v.text()) {
                if let Ok(parsed) = super::parse(text) {
                    if rev.is_none() {
                        *rev = catalog_revision(&parsed);
                    }
                    if let Obj(pfields) = &parsed {
                        if let Some(Arr(tools)) = pfields.get("tools") {
                            for tool in tools {
                                if let Some(valid) = validate_discovered_tool(tool) {
                                    out.push(valid);
                                }
                            }
                        } else if let Some(valid) = validate_discovered_tool(&parsed) {
                            out.push(valid);
                        }
                    }
                }
            }
        }
    }
}

/// Extract validated tool schemas and optional catalog revision from a discover_tools result.
pub(super) fn extract_discovered_tools(result: &Json) -> (Vec<Json>, Option<String>) {
    let mut out = Vec::new();
    let mut rev = None;
    collect_discovered_from_obj(result, &mut out, &mut rev);
    (out, rev)
}

// Parsed JSON number spelling is retained. Compare the closed unit interval
// without floating-point underflow/rounding or expanding exponent powers.
fn exponent_value(exponent:&str)->i64 {
    let negative=exponent.starts_with('-');
    let value=exponent.trim_start_matches(['+','-']).bytes().fold(0i64,|n,b|n.saturating_mul(10).saturating_add((b-b'0')as i64));
    if negative {value.saturating_neg()}else{value}
}
pub(super) fn integer_number(number:&str)->bool {
    let unsigned=number.strip_prefix('-').unwrap_or(number);
    let (mantissa,exponent)=unsigned.split_once(['e','E']).unwrap_or((unsigned,"0"));
    if mantissa.bytes().all(|b|b==b'.'||b==b'0') {return true;}
    let fraction=mantissa.split_once('.').map(|(_,f)|f.len()).unwrap_or(0);
    let trailing=mantissa.bytes().rev().filter(|b|*b!=b'.').take_while(|b|*b==b'0').count();
    exponent_value(exponent).saturating_add(trailing as i64).saturating_sub(fraction as i64)>=0
}
// Explicit version-one low-level bindings retain numeric ID one. Accept
// equivalent bounded spellings; current product requests use string IDs.
pub(super) fn reply_id(value:&Json)->bool {
    matches!(value,Num(number) if number.len()<=64 && integer_number(number) && unit_interval(number) && number.split(['e','E']).next().unwrap_or("").bytes().any(|b|matches!(b,b'1'..=b'9')))
}
// Common payload shape only. Callers retain their existing direction, ID,
// negotiated phase, framing and correlation rules; no payload is executed.
pub(super) fn response(value:&Json)->Result<()> {
    if !matches!(value,Obj(_))||value.get("jsonrpc")!=Ok(&Str("2.0".into()))||value.get("method").is_ok() {return Err("Invalid MCP response direction or version".into());}
    let result=value.get("result");let error=value.get("error");
    if result.is_ok()==error.is_ok() {return Err("MCP response requires exactly one result or error".into());}
    if let Ok(result)=result {
        if !matches!(result,Obj(_)) {return Err("MCP response result must be an object".into());}
        meta(result)?;
    }
    if let Ok(error)=error {
        if !matches!(error,Obj(_)) {return Err("MCP error must be an object".into());}
        if !matches!(error.get("code"),Ok(Num(code)) if integer_number(code)) {return Err("MCP error code must be an integer number".into());}
        text_field(error,"message",true)?;
    }
    Ok(())
}
fn unit_interval(number: &str) -> bool {
    let negative=number.starts_with('-');let unsigned=number.strip_prefix('-').unwrap_or(number);
    let (mantissa,exponent)=unsigned.split_once(['e','E']).unwrap_or((unsigned,"0"));
    let before=mantissa.find('.').unwrap_or(mantissa.len()) as i64;
    let mut first=None;let mut index=0i64;let mut one=true;
    for byte in mantissa.bytes().filter(|b|*b!=b'.') {
        if first.is_none() && byte!=b'0' {first=Some(index);one=byte==b'1';}
        else if first.is_some() && byte!=b'0' {one=false;}
        index+=1;
    }
    let Some(first)=first else {return true;};
    if negative {return false;}
    let power=before.saturating_sub(first).saturating_sub(1).saturating_add(exponent_value(exponent));
    power<0 || (power==0 && one)
}
fn text_field(value: &Json, key: &str, required: bool) -> Result<()> {
    match value.get(key) {
        Ok(Str(_))=>Ok(()), Err(_) if !required=>Ok(()),
        _=>Err(format!("MCP content {key} must be text"))
    }
}
fn meta(value: &Json) -> Result<()> {
    if let Ok(value)=value.get("_meta") {if !matches!(value,Obj(_)) {return Err("MCP _meta must be an object".into());}}
    Ok(())
}
pub(super) fn notification_params(value:&Json)->Result<()> {
    if let Ok(params)=value.get("params") {
        if !matches!(params,Obj(_)) {return Err("MCP notification params must be an object".into());}
        meta(params)?;
    }
    Ok(())
}
// Versioned notification shapes; payloads remain untrusted data.
pub(super) fn notification(version:&str,value:&Json)->Result<()> {
    if !VERSIONS.contains(&version){return Err("Unsupported MCP notification revision".into());}
    notification_params(value)?;
    let method=value.get("method")?.text()?;
    if !["notifications/progress","notifications/message","notifications/cancelled","notifications/resources/updated"].contains(&method){return Ok(());}
    let params=value.get("params")?;
    match method {
        "notifications/progress"=>{
            payload_id(params.get("progressToken")?)?;
            if !matches!(params.get("progress"),Ok(Num(_))){return Err("MCP progress requires a number".into());}
            if let Ok(total)=params.get("total"){if !matches!(total,Num(_)){return Err("MCP progress total must be a number".into());}}
            text_field(params,"message",false)?;
        }
        "notifications/message"=>{
            if !["debug","info","notice","warning","error","critical","alert","emergency"].contains(&params.get("level")?.text()?){return Err("Invalid MCP logging level".into());}
            params.get("data")?; // Presence matters: null is valid data.
            text_field(params,"logger",false)?;
        }
        "notifications/cancelled"=>{payload_id(params.get("requestId")?)?;text_field(params,"reason",false)?;}
        "notifications/resources/updated"=>text_field(params,"uri",true)?,
        _=>{}
    }
    Ok(())
}
fn payload_id(value:&Json)->Result<()> {
    // Payload IDs are borrowed under the event bound, not transport-ID caps.
    if matches!(value,Str(_))||matches!(value,Num(n) if integer_number(n)){Ok(())}else{Err("MCP notification payload ID must be text or an integer number".into())}
}

fn annotations(version: &str, value: &Json) -> Result<()> {
    let Ok(value)=value.get("annotations") else {return Ok(());};
    let Obj(fields)=value else {return Err("MCP content annotations must be an object".into());};
    if let Some(value)=fields.get("audience") {
        let Arr(audience)=value else {return Err("MCP content audience must be a role array".into());};
        if audience.iter().any(|role|!matches!(role,Str(role) if role=="user"||role=="assistant")) {return Err("MCP content audience contains an unsupported role".into());}
    }
    if let Some(value)=fields.get("priority") {
        if !matches!(value,Num(number) if unit_interval(number)) {return Err("MCP content priority must be a number between zero and one".into());}
    }
    if modern(version) {text_field(value,"lastModified",false)?;}
    Ok(())
}
fn resource_contents(version: &str, value: &Json) -> Result<()> {
    if !matches!(value,Obj(_)) {return Err("MCP embedded resource contents must be an object".into());}
    text_field(value,"uri",true)?;text_field(value,"mimeType",false)?;
    if modern(version) {meta(value)?;}
    // The official alternatives are anyOf, not XOR. A valid text branch may
    // coexist with an unknown blob extension (and conversely).
    if !matches!(value.get("text"),Ok(Str(_))) && !matches!(value.get("blob"),Ok(Str(_))) {
        return Err("MCP embedded resource requires text or blob text".into());
    }
    Ok(())
}
fn content(version: &str, value: &Json) -> Result<()> {
    if !matches!(value,Obj(_)) {return Err("MCP content member must be an object".into());}
    annotations(version,value)?;
    if modern(version) {meta(value)?;}
    match value.get("type")?.text()? {
        "text"=>text_field(value,"text",true)?,
        "image"|"audio"=>{text_field(value,"data",true)?;text_field(value,"mimeType",true)?;},
        "resource"=>resource_contents(version,value.get("resource")?)?,
        "resource_link" if modern(version)=>{
            text_field(value,"name",true)?;text_field(value,"uri",true)?;
            for key in ["title","description","mimeType"] {text_field(value,key,false)?;}
            if let Ok(value)=value.get("size") {if !matches!(value,Num(_)) {return Err("MCP resource link size must be a number".into());}}
        }
        _=>return Err("Unsupported MCP content type for the negotiated revision".into())
    }
    Ok(())
}

// Validate advertisements without retaining them as instructions or permissions.
pub(super) fn initialization(version:&str,value:&Json)->Result<()> {
    if !VERSIONS.contains(&version){return Err("Unsupported MCP initialization revision".into());}
    text_field(value,"instructions",false)?;
    if modern(version) {text_field(value.get("serverInfo")?,"title",false)?;}
    let capabilities=value.get("capabilities")?;
    if !matches!(capabilities,Obj(_)){return Err("MCP capabilities must be an object".into());}
    for key in ["logging","completions","prompts","resources","tools","experimental"] {
        let Ok(capability)=capabilities.get(key) else {continue;};
        let Obj(fields)=capability else {return Err(format!("MCP {key} capability must be an object"));};
        if key=="experimental"&&fields.values().any(|v|!matches!(v,Obj(_))) {
            return Err("MCP experimental capability values must be objects".into());
        }
        let flags:&[&str]=match key {"prompts"|"tools"=>&["listChanged"],"resources"=>&["subscribe","listChanged"],_=>&[]};
        for flag in flags {if let Some(value)=fields.get(*flag){if !matches!(value,Bool(_)){return Err(format!("MCP {key} {flag} capability must be Boolean"));}}}
    }
    Ok(())
}

pub(super) fn result(version: &str, value: &Json) -> Result<()> {
    let Obj(fields)=value else {return Err("MCP tool result must be an object".into());};
    if !VERSIONS.contains(&version) {return Err("MCP result revision was not negotiated".into());}
    meta(value)?;
    let Arr(items)=value.get("content")? else {return Err("MCP tool result content must be an array".into());};
    for item in items {content(version,item)?;}
    if let Some(value)=fields.get("isError") {
        if !matches!(value,Bool(_)) {return Err("MCP tool result isError must be Boolean".into());}
    }
    if modern(version) {
        if let Some(value)=fields.get("structuredContent") {
            if !matches!(value,Obj(_)) {return Err("MCP structuredContent must be an object".into());}
        }
    }
    Ok(())
}

fn fits(len: usize, extra: usize) -> bool { extra <= CATALOG_LIMIT.saturating_sub(len) }
fn compact_description(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if !fits(out.len(), c.len_utf8()) { break; }
        out.push(c);
    }
    out
}
fn truncate_bytes(value: &str, max: usize) -> String {
    if value.len() <= max { return value.to_string(); }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) { end -= 1; }
    value[..end].to_string()
}
// Full schemas stay in the catalog. This string is only the human/model display.
fn render_compact(previous: &str, rows: &[(&str, &str)]) -> Option<String> {
    if !fits(0, previous.len().saturating_add(1)) { return None; }
    let mut out = String::with_capacity(previous.len().saturating_add(1));
    out.push_str(previous);
    out.push('\n');
    for (i, (name, description)) in rows.iter().enumerate() {
        if i != 0 {
            if !fits(out.len(), 1) { return None; }
            out.push('\n');
        }
        let line = format!("{name} \u{2014} {}", compact_description(description));
        if !fits(out.len(), line.len()) { return None; }
        out.push_str(&line);
    }
    Some(out)
}
fn bounded_summary(previous: &str, rows: &[(&str, &str)]) -> String {
    let note = format!("\n{} tools validated. Full schemas stay in the tool list for inspection; this display was shortened to 64 KiB.\n", rows.len());
    let note = truncate_bytes(&note, CATALOG_LIMIT);
    let mut out = truncate_bytes(previous, CATALOG_LIMIT.saturating_sub(note.len()));
    let room = CATALOG_LIMIT.saturating_sub(out.len());
    out.push_str(&truncate_bytes(&note, room));
    let mut shown = 0usize;
    for (name, _) in rows {
        let line = format!("{name}\n");
        let rest = rows.len().saturating_sub(shown.saturating_add(1));
        let tail = if rest > 0 { format!("… and {rest} more\n").len() } else { 0 };
        if !fits(out.len(), line.len().saturating_add(tail)) { break; }
        out.push_str(&line);
        shown += 1;
    }
    if shown < rows.len() {
        let more = format!("… and {} more\n", rows.len() - shown);
        if fits(out.len(), more.len()) { out.push_str(&more); }
    }
    truncate_bytes(&out, CATALOG_LIMIT)
}
fn display_within_budget(previous: &str, rows: &[(&str, &str)]) -> String {
    render_compact(previous, rows).unwrap_or_else(|| bounded_summary(previous, rows))
}

// Pure whole-page preflight. No partial catalog or cursor reaches application state.
pub(super) fn catalog(version: &str, previous: &str, cursors: &[Json], result: &Json) -> Result<Catalog> {
    if !VERSIONS.contains(&version) {return Err("MCP catalog revision was not negotiated".into());}
    let tools=match result.get("tools")? {Arr(v) if v.len()<=PAGE_LIMIT=>v,_=>return Err(format!("MCP tools page must contain at most {PAGE_LIMIT} tools"))};
    let next=match result.get("nextCursor") {Err(_)=>None,Ok(Str(v)) if v.is_empty()=>None,Ok(Str(v)) if v.len()<=2048=>Some(v.clone()),Ok(Str(_))=>return Err("MCP pagination cursor exceeds limit".into()),_=>return Err("Invalid MCP pagination cursor".into())};
    let mut staged_cursors=cursors.to_vec();
    if let Some(cursor)=&next {
        if cursors.len()>=8 || cursors.contains(&Str(cursor.clone())) {return Err("MCP tool pagination exceeded its limit or repeated a cursor".into());}
        staged_cursors.push(Str(cursor.clone()));
    }
    let mut out=CatalogText{text:String::new(),overflow:false};out.push(previous)?;out.push("\n")?;
    let mut rows=Vec::with_capacity(tools.len());
    let mut has_discover_tools=false;
    for (i,tool) in tools.iter().enumerate() {
        let Obj(fields)=tool else {return Err("MCP tool definition must be an object".into());};
        let name=tool.get("name")?.text()?;
        if name == "discover_tools" { has_discover_tools = true; }
        if name.is_empty() || name.len()>256 || name.chars().any(char::is_control) {return Err("Invalid MCP tool name".into());}
        if let Some(v)=fields.get("description") {if !matches!(v,Str(_)) {return Err("MCP tool description must be text".into());}}
        if modern(version) {if let Some(v)=fields.get("title") {if !matches!(v,Str(_)) {return Err("MCP tool title must be text".into());}}}
        if let Some(v)=fields.get("annotations") {
            let Obj(hints)=v else {return Err("MCP tool annotations must be an object".into());};
            if let Some(v)=hints.get("title") {if !matches!(v,Str(_)) {return Err("MCP annotation title must be text".into());}}
            for key in ["readOnlyHint","destructiveHint","idempotentHint","openWorldHint"] {
                if let Some(v)=hints.get(key) {if !matches!(v,Bool(_)) {return Err("MCP tool annotation hints must be Boolean".into());}}
            }
        }
        let input=tool.get("inputSchema")?;shape(input)?;
        let output=if modern(version) {fields.get("outputSchema")} else {None};
        if let Some(output)=output {shape(output)?;}
        let description=match fields.get("description") {Some(Str(v))=>v.as_str(),_=>""};
        rows.push((name, description));
        if i!=0 {out.push("\n\n")?;}out.push(name)?;out.push("\n")?;out.json(input,0)?;
        if let Some(output)=output {out.push("\nOutput schema (untrusted):\n")?;out.json(output,0)?;}
    }
    let text=if out.overflow {display_within_budget(previous, &rows)} else {out.text};
    let revision=catalog_revision(result);
    Ok(Catalog{text,cursors:staged_cursors,next,has_discover_tools,revision})
}

#[cfg(test)]
fn object_schema() -> Json { super::obj(vec![("type", super::s("object"))]) }
#[cfg(test)]
fn named_tool(name: &str, description: &str, input: Json) -> Json {
    super::obj(vec![
        ("name", super::s(name)),
        ("description", super::s(description)),
        ("inputSchema", input),
    ])
}
#[cfg(test)]
fn tools_result(tools: Vec<Json>) -> Json { super::obj(vec![("tools", Arr(tools))]) }
#[cfg(test)]
fn catalog_err(version: &str, previous: &str, cursors: &[Json], result: &Json) -> String {
    match catalog(version, previous, cursors, result) {
        Err(err) => err,
        Ok(_) => panic!("expected catalog rejection"),
    }
}

#[cfg(test)]
#[test]
fn catalog_display_keeps_full_schemas_for_a_small_page() {
    let alpha = super::obj(vec![
        ("name", super::s("alpha")),
        ("description", super::s("first")),
        ("inputSchema", object_schema()),
        ("outputSchema", object_schema()),
    ]);
    let beta = named_tool("beta", "", object_schema());
    let page = catalog("2025-11-25", "prior", &[], &tools_result(vec![alpha, beta])).unwrap();
    assert_eq!(
        page.text,
        "prior\nalpha\n{\"type\":\"object\"}\nOutput schema (untrusted):\n{\"type\":\"object\"}\n\nbeta\n{\"type\":\"object\"}"
    );
    assert!(page.next.is_none());
    assert!(page.cursors.is_empty());
}

#[cfg(test)]
#[test]
fn catalog_accepts_a_page_above_the_old_128_cap_with_full_schemas() {
    let tools = (0..200).map(|i| named_tool(&format!("n{i:03}"), "short", object_schema())).collect();
    let page = catalog("2025-11-25", "", &[], &tools_result(tools)).unwrap();
    assert!(page.text.contains("n000\n{\"type\":\"object\"}"));
    assert!(page.text.contains("n199\n{\"type\":\"object\"}"));
    assert!(!page.text.contains('\u{2014}'));
    assert!(page.text.len() <= CATALOG_LIMIT);
}

#[cfg(test)]
#[test]
fn catalog_accepts_1024_tools_on_one_page() {
    let tools = (0..1024).map(|i| named_tool(&format!("t{i:04}"), "", object_schema())).collect();
    let page = catalog("2025-06-18", "", &[], &tools_result(tools)).unwrap();
    assert!(page.text.contains("t0000\n{\"type\":\"object\"}"));
    assert!(page.text.contains("t1023\n{\"type\":\"object\"}"));
    assert!(page.text.len() <= CATALOG_LIMIT);
}

#[cfg(test)]
#[test]
fn catalog_switches_to_compact_lines_when_full_schemas_exceed_64_kib() {
    let pad = "p".repeat(2000);
    let tools = (0..40).map(|i| {
        let input = super::obj(vec![
            ("type", super::s("object")),
            ("properties", super::obj(vec![("note", super::obj(vec![
                ("type", super::s("string")),
                ("description", super::s(&pad)),
            ]))])),
        ]);
        named_tool(&format!("wide_{i:02}"), &format!("row {i}"), input)
    }).collect();
    let page = catalog("2025-11-25", "", &[], &tools_result(tools)).unwrap();
    assert!(page.text.len() <= CATALOG_LIMIT, "{}", page.text.len());
    assert!(page.text.contains("wide_00 \u{2014} row 0"));
    assert!(page.text.contains("wide_39 \u{2014} row 39"));
    assert!(!page.text.contains(&pad));
}

#[cfg(test)]
#[test]
fn catalog_bounds_the_summary_when_compact_lines_exceed_64_kib() {
    let blob = "d".repeat(4000);
    let tools = (0..20).map(|i| {
        let input = super::obj(vec![
            ("type", super::s("object")),
            ("properties", super::obj(vec![("note", super::obj(vec![
                ("type", super::s("string")),
                ("description", super::s(&blob)),
            ]))])),
        ]);
        named_tool(&format!("n{i:02}"), &blob, input)
    }).collect();
    let page = catalog("2025-11-25", "prior", &[], &tools_result(tools)).unwrap();
    assert!(page.text.len() <= CATALOG_LIMIT, "{}", page.text.len());
    assert!(page.text.contains("20 tools validated"));
    assert!(page.text.contains("shortened to 64 KiB"));
    assert!(!page.text.contains(&"d".repeat(100)));
}

#[cfg(test)]
#[test]
fn catalog_still_rejects_a_later_invalid_schema_after_display_overflow() {
    let pad = "z".repeat(70_000);
    let huge = super::obj(vec![
        ("type", super::s("object")),
        ("properties", super::obj(vec![("note", super::obj(vec![
            ("type", super::s("string")),
            ("description", super::s(&pad)),
        ]))])),
    ]);
    let bad = super::obj(vec![
        ("name", super::s("bad")),
        ("inputSchema", super::obj(vec![("type", super::s("string"))])),
    ]);
    let err = catalog_err("2025-11-25", "", &[], &tools_result(vec![named_tool("ok", "row", huge), bad]));
    assert_eq!(err, "MCP tool schema type must be object");
}

#[cfg(test)]
#[test]
fn catalog_rejects_a_page_above_1024_tools() {
    let tools = (0..1025).map(|i| named_tool(&format!("t{i:04}"), "", object_schema())).collect();
    let err = catalog_err("2025-11-25", "", &[], &tools_result(tools));
    assert!(err.contains("at most 1024"), "{err}");
}

#[cfg(test)]
#[test]
fn catalog_keeps_pagination_cursor_rules() {
    let tool = named_tool("alpha", "", object_schema());
    let numbered = super::obj(vec![
        ("tools", Arr(vec![tool.clone()])),
        ("nextCursor", Num("1".into())),
    ]);
    assert!(catalog_err("2025-11-25", "", &[], &numbered).contains("Invalid MCP pagination cursor"));
    let long = "c".repeat(2049);
    let oversized = super::obj(vec![
        ("tools", Arr(vec![tool.clone()])),
        ("nextCursor", super::s(&long)),
    ]);
    assert!(catalog_err("2025-11-25", "", &[], &oversized).contains("MCP pagination cursor exceeds limit"));
    let repeated = super::obj(vec![
        ("tools", Arr(vec![tool.clone()])),
        ("nextCursor", super::s("page-2")),
    ]);
    let prior = [super::s("page-2")];
    assert!(catalog_err("2025-11-25", "", &prior, &repeated).contains("exceeded its limit or repeated a cursor"));
    let eight: Vec<Json> = (0..8).map(|i| super::s(&format!("c{i}"))).collect();
    let fresh = super::obj(vec![
        ("tools", Arr(vec![tool.clone()])),
        ("nextCursor", super::s("fresh")),
    ]);
    assert!(catalog_err("2025-11-25", "", &eight, &fresh).contains("exceeded its limit or repeated a cursor"));
    let page = catalog("2025-11-25", "", &[], &repeated).unwrap();
    assert_eq!(page.next.as_deref(), Some("page-2"));
    assert_eq!(page.cursors, vec![super::s("page-2")]);
    let empty = super::obj(vec![
        ("tools", Arr(vec![tool])),
        ("nextCursor", super::s("")),
    ]);
    let page = catalog("2025-11-25", "", &[], &empty).unwrap();
    assert!(page.next.is_none());
    assert!(page.cursors.is_empty());
}

#[cfg(test)]
#[test]
fn catalog_rejects_a_control_character_in_a_tool_name() {
    let tool = named_tool("bad\nname", "", object_schema());
    let err = catalog_err("2025-11-25", "", &[], &tools_result(vec![tool]));
    assert_eq!(err, "Invalid MCP tool name");
}

#[cfg(test)]
#[test]
fn catalog_rejects_a_non_object_output_schema() {
    let tool = super::obj(vec![
        ("name", super::s("alpha")),
        ("inputSchema", object_schema()),
        ("outputSchema", super::obj(vec![("type", super::s("string"))])),
    ]);
    let err = catalog_err("2025-11-25", "", &[], &tools_result(vec![tool]));
    assert!(err.contains("type must be object"), "{err}");
}

#[cfg(test)]
#[test]
fn catalog_detects_discover_tools_and_revision() {
    let hot = named_tool("discover_tools", "Progressive tool discovery", object_schema());
    let payload = super::obj(vec![
        ("tools", Arr(vec![hot])),
        ("revision", super::s("rev-42")),
    ]);
    let page = catalog("2025-11-25", "", &[], &payload).unwrap();
    assert!(page.has_discover_tools);
    assert_eq!(page.revision.as_deref(), Some("rev-42"));
    assert!(is_stale_error("error: REA-WORKSHOP-STALE catalog changed"));
    assert!(!is_stale_error("ordinary error"));
}

#[cfg(test)]
#[test]
fn extract_discovered_tools_validates_schemas_from_mcp_content() {
    let cold = named_tool("cold_disassemble", "Cold binary tool", object_schema());
    let bad = super::obj(vec![
        ("name", super::s("bad_tool")),
        ("inputSchema", super::obj(vec![("type", super::s("string"))])),
    ]);
    let inner = super::obj(vec![
        ("tools", Arr(vec![cold, bad])),
        ("revision", super::s("rev-99")),
    ]).string();
    let mcp_result = super::obj(vec![
        ("content", Arr(vec![super::obj(vec![("type", super::s("text")), ("text", super::s(&inner))])])),
        ("isError", Bool(false)),
    ]);
    let (tools, rev) = extract_discovered_tools(&mcp_result);
    assert_eq!(rev.as_deref(), Some("rev-99"));
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].get("name").unwrap().text().unwrap(), "cold_disassemble");
    let args = discover_tools_arguments(&super::obj(vec![
        ("query", super::s("cold_disassemble")),
        ("category", super::s("binary")),
        ("limit", Num("8".into())),
        ("include_schema", Bool(true)),
    ]));
    assert_eq!(args.get("query").unwrap().text().unwrap(), "cold_disassemble");
    assert_eq!(args.get("category").unwrap().text().unwrap(), "binary");
    assert_eq!(args.get("include_schema").unwrap(), &Bool(true));
}
