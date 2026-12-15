//! Explicit per-connection generation controls; defaults never add provider flags.
use super::*;

const CHAT_TEMPLATE_ON: &str = "template_on";
const CHAT_TEMPLATE_OFF: &str = "template_off";

fn ollama_gpt_oss(p: &Json) -> bool {
    if text(p, "protocol") != "local" {
        return false;
    }
    let model = text(p, "model").to_ascii_lowercase();
    let name = model.rsplit('/').next().unwrap_or_default();
    name.split(':').next() == Some("gpt-oss")
}

fn thinking_mode(p: &Json) -> String {
    let mode = text(p, "thinking");
    if ollama_gpt_oss(p) && matches!(mode.as_str(), "off" | "on" | "max") {
        return "default".to_string();
    }
    mode
}

fn chat_thinking_toggle(mode: &str) -> Option<bool> {
    match mode {
        CHAT_TEMPLATE_ON => Some(true),
        CHAT_TEMPLATE_OFF => Some(false),
        _ => None,
    }
}
pub(super) fn migrated(p:&Json)->Json {
 let mut out=p.clone();
 if get(p,"thinking")==&Null {let old=text(p,"reasoning");let value=old.strip_prefix("chat_").or_else(||old.strip_prefix("local_")).or_else(||old.strip_prefix("messages_")).or_else(||old.strip_prefix("content_")).unwrap_or("");put(&mut out,"thinking",s(value));}
 if text(p,"protocol")=="aicore" && get(p,"thinking")==&Null {put(&mut out,"thinking",s("off"));}
 if get(p,"output_field")==&Null {put(&mut out,"output_field",s(&text(p,"output_parameter")));}
 if get(p,"context_tokens")==&Null && text(p,"protocol")=="local" {put(&mut out,"context_tokens",get(p,"local_context_tokens").clone());}
 out
}
fn canonical(p:&Json)->Json {
 let mut out=p.clone();let mode=thinking_mode(p);let protocol=text(p,"protocol");
  let reason=match protocol.as_str(){"chat" if !["","default"].contains(&mode.as_str()) && chat_thinking_toggle(&mode).is_none()=>format!("chat_{mode}"),"local" if ["on","off"].contains(&mode.as_str())=>format!("local_{mode}"),"messages" if mode.starts_with("adaptive")=>format!("messages_{mode}"),"content" if ["low","high"].contains(&mode.as_str())=>format!("content_{mode}"),"aicore" if mode=="thinking"=>"aicore_thinking".into(),_=>String::new()};
 put(&mut out,"reasoning",s(&reason));put(&mut out,"output_parameter",s(if protocol=="chat"{get(p,"output_field").text().unwrap_or("")}else{""}));
 put(&mut out,"local_context_tokens",if protocol=="local"{get(p,"context_tokens").clone()}else{Null});out
}
pub(super) fn validate_bytes(p:&Json)->Result<()> {crate::generation::validate(&canonical(&migrated(p)),&text(p,"protocol"))}
fn integer(v:&Json,key:&str,max:usize)->Result<usize>{let raw=match get(v,key){Null=>String::new(),Str(x)|Num(x)=>x.trim().into(),_=>return Err(format!("Invalid {key}"))};if raw.trim().is_empty(){return Ok(0);}let n=raw.parse::<usize>().map_err(|_|format!("{key}: enter a whole number"))?;if n>max{return Err(format!("{key} exceeds {max}"));}Ok(n)}
pub(crate) fn validate(p:&Json)->Result<()> {
    match get(p,"tool_format"){Null=>{},Str(v) if ["","json","structured"].contains(&v.as_str())=>{},_=>return Err("Choose JSON text or structured tool proposals".into())}
    if get(p,"thinking")==&Null {crate::generation::validate(p,&text(p,"protocol"))?;}
    let migrated=migrated(p);let p=&migrated;validate_bytes(p)?;
    let mode=thinking_mode(p);let protocol=text(p,"protocol");
    let allowed=match protocol.as_str(){"chat"=>vec!["","default","none","minimal","low","medium","high","xhigh","max",CHAT_TEMPLATE_ON,CHAT_TEMPLATE_OFF],"local"=>vec!["","default","off","on","low","medium","high","max"],"messages"=>vec!["","default","off","adaptive","adaptive_low","adaptive_medium","adaptive_high","budget"],"content"=>vec!["","default","low","high","budget"],"aicore"=>vec!["","default","off","thinking"],_=>vec![""]};
    if !allowed.contains(&mode.as_str()){return Err("Thinking setting does not match this API type; select Server default".into());}
    let output=integer(p,"output_tokens",crate::generation::output_ceiling(&protocol))?;let context=integer(p,"context_tokens",i32::MAX as usize)?;let budget=integer(p,"thinking_tokens",1_000_000)?;
    if protocol!="local" && protocol!="aicore" && context>0 && (context<256 || output>=context){return Err("Context must be at least 256 and larger than the output limit".into());}
    if protocol=="messages"&&mode=="budget"&&(budget<1024||budget>=if output==0{4096}else{output}){return Err("Thinking budget must be at least 1024 and below the output limit".into());}
    if !["","max_tokens","max_completion_tokens"].contains(&text(p,"output_field").as_str()){return Err("Choose the output parameter".into());}Ok(())
}
pub(super) fn apply(p:&Json,body:&mut Json,messages:&[Json])->Result<()> {
    validate(p)?;let migrated=migrated(p);let p=&migrated;crate::generation::apply(body,&canonical(p),&text(p,"protocol"),messages)?;
    let mode=thinking_mode(p);let protocol=text(p,"protocol");let output=integer(p,"output_tokens",i32::MAX as usize)?;let context=integer(p,"context_tokens",i32::MAX as usize)?;let budget=integer(p,"thinking_tokens",1_000_000)?;
    // Advisory user budget, not an assertion about a remote tokenizer or capacity.
    let estimated=(body.string().len()+3)/4;
    if protocol!="local" && protocol!="aicore" && context>0 && estimated+output>context{return Err(format!("Estimated context budget exceeded ({estimated} input + {output} reserved output). Compact this conversation or adjust this connection's context budget."));}
    match protocol.as_str(){
        "chat" => {
            if let Some(enabled) = chat_thinking_toggle(&mode) {
                put(body, "chat_template_kwargs", obj(vec![("enable_thinking", Bool(enabled))]));
            }
        }
        "local"=>{let mut options=obj(vec![]);if context>0{put(&mut options,"num_ctx",Num(context.to_string()));}if output>0{put(&mut options,"num_predict",Num(output.to_string()));}if context>0||output>0{put(body,"options",options);}match mode.as_str(){"on"=>put(body,"think",Bool(true)),"off"=>put(body,"think",Bool(false)),""|"default"=>{},_=>put(body,"think",s(&mode))}},
        "messages"=>{if output>0{put(body,"max_tokens",Num(output.to_string()));}if mode=="budget"{put(body,"thinking",obj(vec![("type",s("enabled")),("budget_tokens",Num(budget.to_string()))]));}else if let Some(effort)=mode.strip_prefix("adaptive_"){put(body,"thinking",obj(vec![("type",s("adaptive"))]));put(body,"output_config",obj(vec![("effort",s(effort))]));}else if mode=="off"{put(body,"thinking",obj(vec![("type",s("disabled"))]));}},
        "content"=>{let mut config=obj(vec![]);if output>0{put(&mut config,"maxOutputTokens",Num(output.to_string()));}if mode=="budget"{put(&mut config,"thinkingConfig",obj(vec![("thinkingBudget",Num(budget.to_string()))]));}else if ["low","high"].contains(&mode.as_str()){put(&mut config,"thinkingConfig",obj(vec![("thinkingLevel",s(&mode))]));}if output>0||(!mode.is_empty()&&mode!="default"){put(body,"generationConfig",config);}},
        "aicore"=>{let mut config=obj(vec![("max_output_tokens",Num(if output==0{512}else{output}.to_string())),("enable_thinking",Bool(mode=="thinking"))]);let temperature=text(p,"temperature");if !temperature.trim().is_empty(){let n=temperature.trim().parse::<f32>().map_err(|_|"AICore temperature must be between 0 and 1")?;if !n.is_finite()||!(0.0..=1.0).contains(&n){return Err("AICore temperature must be between 0 and 1".into());}put(&mut config,"temperature",Num(n.to_string()));}let top_k=integer(p,"top_k",64)?;if top_k>0{put(&mut config,"top_k",Num(top_k.to_string()));}put(body,"generation",config);},
        _=>{}
    }Ok(())
}
pub(super) fn modal_for(st:&Json)->Json {
    let migrated=migrated(get(st,"edit"));let p=&migrated;let protocol=text(p,"protocol");let mode=thinking_mode(p);let mut options=vec![("Server default","default")];
    match protocol.as_str(){"chat"=>options.extend([("None","none"),("Minimal","minimal"),("Low","low"),("Medium","medium"),("High","high"),("Extra high","xhigh"),("Maximum","max"),
        ("On (compatible chat template)",CHAT_TEMPLATE_ON),("Off (compatible chat template)",CHAT_TEMPLATE_OFF)]),
        "local" if ollama_gpt_oss(p) => options.extend([("Low","low"),("Medium","medium"),("High","high")]),
        "local"=>options.extend([("Off","off"),("On","on"),("Low","low"),("Medium","medium"),("High","high"),("Maximum","max")]),"messages"=>options.extend([("Off","off"),("Adaptive","adaptive"),("Adaptive · low","adaptive_low"),("Adaptive · medium","adaptive_medium"),("Adaptive · high","adaptive_high"),("Manual token budget","budget")]),"content"=>options.extend([("Low","low"),("High","high"),("Token budget","budget")]),"aicore"=>{options[0]=("Off (default)","off");options.push(("On","thinking"));},_=>{}}
    let output_label=if protocol=="aicore"{format!("Maximum output tokens (1–{}; blank = 512)",crate::generation::output_ceiling(&protocol))}else{"Maximum output tokens (blank = default)".to_string()};
    let mut fields=vec![interaction::choice("thinking","Thinking",if mode.is_empty(){if protocol=="aicore"{"off"}else{"default"}}else{&mode},&options)];
    if protocol!="aicore" {fields.push(field_ui("context_tokens",if protocol=="local"{"Context size (tokens; blank = server default)"}else{"Context budget (estimated tokens; blank = no app limit)"},&text(p,"context_tokens"),"text"));}
    fields.push(field_ui("output_tokens",&output_label,&text(p,"output_tokens"),"text"));
    if protocol=="aicore"{fields.push(field_ui("temperature","Temperature (0–1; blank = device default)",&text(p,"temperature"),"text"));fields.push(field_ui("top_k","Top K (1–64; blank = device default)",&text(p,"top_k"),"text"));}
    if protocol=="chat"{fields.push(interaction::choice("output_field","Output parameter",if text(p,"output_field").is_empty(){""}else{p.get("output_field").unwrap().text().unwrap_or("")},&[("Choose supported field",""),("max_completion_tokens","max_completion_tokens"),("max_tokens (compatible servers)","max_tokens")]));}
    if ["messages","content"].contains(&protocol.as_str()){fields.push(field_ui("thinking_tokens","Thinking token budget (manual budget mode)",&text(p,"thinking_tokens"),"text"));}
    fields.push(field_ui("context_bytes","Context budget (text + encoded image bytes; optional)",&text(p,"context_bytes"),"text"));
    fields.push(field_ui("compaction_bytes","Compaction reminder (text + encoded image bytes; optional)",&text(p,"compaction_bytes"),"text"));
    fields.push(interaction::choice("tool_format","Tool proposal format",if text(p,"tool_format")=="structured"{"structured"}else{"json"},&[("JSON text","json"),("Structured function","structured")]));
    fields.push(field_ui("tool_support","Tool format support","Structured function declares one workspace operation when this agent permits tools. Enable it only on models and servers that support function calling. All proposals still use the existing user review, rules and tool-result conversation; provider call objects are not replayed. Provider-hosted search uses its separate configured workflow.","readonly"));
    fields.push(field_ui("support","Provider support","Choose controls supported by this model and server. Chat template On/Off requires server support for enable_thinking. Ollama GPT-OSS uses effort levels and always thinks. Server default uses the provider default when available. Estimated token budgets are approximate. Byte budgets count exact UTF-8 message content. Neither increases server capacity.","readonly"));
    fields.push(field_ui("model_metadata","Model-reported capabilities",&model_metadata::display(st),"readonly"));
    let mut buttons=vec![button("Apply to connection","generation_apply"),button("Reset overrides","profile_generation_reset")];
    if ["content","local"].contains(&protocol.as_str()) {buttons.insert(0,button("Read model capabilities","model_metadata"));}
    if protocol=="local" {buttons.insert(1,button("Read server version","model_metadata_version"));}
    modal("Thinking and context",fields,buttons)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(protocol: &str, model: &str, setting: &str) -> Json {
        let profile = obj(vec![
            ("protocol", s(protocol)),
            ("model", s(model)),
            ("thinking", s(setting)),
        ]);
        let mut body = obj(vec![]);
        apply(&profile, &mut body, &[]).unwrap();
        body
    }

    #[test]
    fn chat_template_toggle_is_distinct_from_reasoning_effort() {
        for (mode, enabled) in [(CHAT_TEMPLATE_ON, true), (CHAT_TEMPLATE_OFF, false)] {
            let body = request("chat", "Qwen/Qwen3-8B", mode);
            assert_eq!(get(get(&body, "chat_template_kwargs"), "enable_thinking"), &Bool(enabled));
            assert_eq!(get(&body, "reasoning_effort"), &Null);
        }
        let body = request("chat", "gpt-5", "high");
        assert_eq!(get(&body, "reasoning_effort"), &s("high"));
        assert_eq!(get(&body, "chat_template_kwargs"), &Null);
    }

    #[test]
    fn ollama_gpt_oss_uses_effort_levels() {
        for effort in ["low", "medium", "high"] {
            assert_eq!(get(&request("local", "gpt-oss:20b", effort), "think"), &s(effort));
        }
        for legacy_setting in ["on", "off", "max"] {
            assert_eq!(get(&request("local", "gpt-oss:120b", legacy_setting), "think"), &Null);
        }
        assert_eq!(get(&request("local", "qwen3:8b", "off"), "think"), &Bool(false));
    }
}

/// Extra request fields a connection adds to every Responses-format request.
/// The value is a JSON object, stored as an object or as its JSON text, of at
/// most 4096 bytes. Fields the request builder controls are refused so the
/// extra fields cannot replace the model, input, tools, stream, storage, or
/// cache settings. An empty value adds nothing. Other API formats ignore it.
const EXTRA_BODY_LIMIT: usize = 4096;
const EXTRA_BODY_RESERVED: &[&str] = &[
    "model", "input", "messages", "stream", "store", "prompt_cache_key", "tools", "tool_choice",
    "instructions", "max_output_tokens", "include",
];

pub fn extra_body(p: &Json) -> Result<Option<Json>> {
    let raw = get(p, "extra_body");
    let value = match raw {
        Null => return Ok(None),
        Str(text) if text.trim().is_empty() => return Ok(None),
        Str(text) => {
            if text.len() > EXTRA_BODY_LIMIT {
                return Err(format!("Extra request fields must be at most {EXTRA_BODY_LIMIT} bytes"));
            }
            parse(text.trim()).map_err(|_| "Extra request fields must be a JSON object".to_string())?
        }
        other => other.clone(),
    };
    let Obj(fields) = &value else {
        return Err("Extra request fields must be a JSON object".into());
    };
    if value.string().len() > EXTRA_BODY_LIMIT {
        return Err(format!("Extra request fields must be at most {EXTRA_BODY_LIMIT} bytes"));
    }
    for key in fields.keys() {
        if EXTRA_BODY_RESERVED.contains(&key.as_str()) {
            return Err(format!("Extra request fields cannot set {key}, which this connection controls"));
        }
    }
    Ok(Some(value))
}

/// Merge the connection's extra request fields into a Responses-format body.
pub fn apply_extra_body(body: &mut Json, p: &Json, protocol: &str) -> Result<()> {
    if protocol != "responses" {
        return Ok(());
    }
    let Some(extra) = extra_body(p)? else { return Ok(()) };
    if let (Obj(target), Obj(fields)) = (&mut *body, &extra) {
        for (key, value) in fields {
            target.insert(key.clone(), value.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod extra_body_tests {
    use super::*;

    #[test]
    fn extra_fields_merge_only_into_responses_requests() {
        let p = obj(vec![("extra_body", s("{\"metadata\":{\"team\":\"lab\"},\"temperature\":0}"))]);
        let mut body = obj(vec![("model", s("m")), ("input", Arr(vec![]))]);
        apply_extra_body(&mut body, &p, "responses").unwrap();
        assert_eq!(text(get(&body, "metadata"), "team"), "lab");
        let mut chat = obj(vec![("model", s("m"))]);
        apply_extra_body(&mut chat, &p, "chat").unwrap();
        assert!(get(&chat, "metadata") == &Null);
    }

    #[test]
    fn controlled_fields_non_objects_and_oversized_values_are_refused() {
        let controlled = obj(vec![("extra_body", s("{\"store\":true}"))]);
        assert!(extra_body(&controlled).unwrap_err().contains("store"));
        let array = obj(vec![("extra_body", s("[1]"))]);
        assert!(extra_body(&array).is_err());
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(4100));
        assert!(extra_body(&obj(vec![("extra_body", s(&big))])).is_err());
        assert!(extra_body(&obj(vec![])).unwrap().is_none());
    }
}
