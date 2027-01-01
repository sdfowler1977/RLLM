//! Native reverse-engineering command, image, debugger, and bridge operations.
#![allow(dead_code)]

use crate::Json;

#[path = "analysis_session/binary.rs"] mod binary;
#[path = "analysis_session/arch_decode.rs"] mod arch_decode;
#[path = "analysis_session/commands.rs"] mod commands;
#[path = "analysis_session/disassembly.rs"] mod disassembly;
#[path = "analysis_session/dwarf.rs"] mod dwarf;
#[path = "analysis_session/cutter.rs"] mod cutter;
#[path = "analysis_session/debugger.rs"] mod debugger;
#[path = "analysis_session/tasks.rs"] mod tasks;

pub const TOOLS: &[&str] = &[
    "start_rizin_debug_session", "rizin_debug_command", "rizin_debug_session_status",
    "close_rizin_debug_session", "execute_rizin_command", "cutter_command",
    "list_cutter_sessions", "inspect_with_objdump",
    "submit_rizin_task", "poll_rizin_task", "cancel_rizin_task",
];

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "execute_rizin_command" => commands::execute(args),
        "inspect_with_objdump" => disassembly::inspect(args),
        "list_cutter_sessions" => cutter::list_sessions(args),
        "cutter_command" => cutter::command(args),
        "start_rizin_debug_session" | "rizin_debug_command" |
        "rizin_debug_session_status" | "close_rizin_debug_session" => debugger::call(tool,args),
        "submit_rizin_task" | "poll_rizin_task" | "cancel_rizin_task" => tasks::call(tool,args),
        _ => Err(format!("{tool} is not implemented by the native analysis lane")),
    }
}

pub(super) fn object(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k,v)|(k.to_owned(),v)).collect::<crate::JsonObject>())
}
pub(super) fn s(value: impl AsRef<str>) -> Json { Json::Str(value.as_ref().to_owned()) }
pub(super) fn n(value: impl ToString) -> Json { Json::Num(value.to_string()) }
pub(super) fn b(value: bool) -> Json { Json::Bool(value) }
pub(super) fn arr(values: impl IntoIterator<Item=Json>) -> Json { Json::Arr(values.into_iter().collect()) }
pub(super) fn field<'a>(args: &'a Json,key:&str)->Option<&'a Json>{match args{Json::Obj(m)=>m.get(key),_=>None}}
pub(super) fn text<'a>(args:&'a Json,key:&str)->Option<&'a str>{field(args,key).and_then(|x|x.text().ok())}
pub(super) fn integer(args:&Json,key:&str)->Option<u64>{field(args,key).and_then(|v|match v{Json::Num(n)=>n.parse().ok(),_=>None})}
pub(super) fn boolean(args:&Json,key:&str)->Option<bool>{field(args,key).and_then(|v|match v{Json::Bool(b)=>Some(*b),_=>None})}
pub(super) fn has_nul(s:&str)->bool{s.as_bytes().contains(&0)}
pub(super) fn error_result(value:Json)->Result<Json,String>{Err(value.string())}
pub(super) fn quote(value:&str)->String{Json::Str(value.to_owned()).string()}

pub(super) fn input_error(operation:&str,message:&str,remediation:&str,issues:Vec<(String,String,String)>)->Json{
    object(vec![("error",object(vec![
        ("code",s("invalid_request")),("category",s("invalid_input")),("message",s(message)),("retryable",b(false)),
        ("remediation",object(vec![("action",s(remediation))])),("details",object(vec![
            ("operation",s(operation)),("issues",arr(issues.into_iter().map(|(path,reason,message)|object(vec![
                ("path",Json::Arr(vec![s(path)])),("reason",s(reason)),("message",s(message))
            ]))))
        ]))
    ]))])
}

pub(super) fn missing_session(operation:&str,session_id:&str)->Json{
    let message=format!("No native debug session has this session_id in this REA server.");
    let remediation="Use a session_id that start_rizin_debug_session returned in this server process; close_rizin_debug_session releases a session's ID. Call start_rizin_debug_session to begin a new session.";
    input_error(operation,&message,remediation,vec![("session_id".into(),"invalid_value".into(),format!("No native debug session has the session_id {} in this REA server.",quote(session_id)))])
}

/// The single capability-unavailable sentence every analysis lane in this
/// module reports. Owned here so the wording has one owner.
pub(super) const GENERIC_CAPABILITY: &str = "This analysis is unavailable for the current target. Choose another analysis or target.";

pub(super) fn capability_error(provider:&str,operation:&str,reason:&str)->Json{
    object(vec![("error",object(vec![
        ("code",s("capability_unavailable")),("category",s("unsupported_provider")),("message",s(GENERIC_CAPABILITY)),("retryable",b(false)),
        ("remediation",object(vec![("action",s(GENERIC_CAPABILITY))])),("details",object(vec![
            ("provider_id",s(provider)),("operation",s(operation)),("reason",s(reason))
        ]))
    ]))])
}

/// Build a canonical Evidence record from a verified file and the captured raw output.
pub(super) fn file_evidence(image:&binary::Image,operation:&str,parameters:Json,provider:Json,normalized:Json,raw:Json,limitations:Vec<String>)->Json{
    let path=image.absolute_path();
    let identity=object(vec![("kind",s("file")),("sha256",s(image.digest())),("format",s(&image.format)),
        ("architecture",if image.bits==0 {Json::Null}else{s(&image.architecture)}),("selection",Json::Null)]);
    let subject=object(vec![("identity",identity),("name",s(image.file_name())),("local_path",s(&path))]);
    let content=object(vec![
        ("evidence_format",n(2)),("subject",subject),
        ("provider",provider),
        ("analysis_profile",Json::Null),("predicate_type",s("rea.command-observation")),("operation",s(operation)),
        ("parameters",parameters),("caller_input_path",s(image.path.display().to_string())),
        ("raw_result",raw),("normalized_result",normalized),("confidence",s("observed")),
        ("authority",s("shipped-artifact")),("environment",Json::Null),("limitations",arr(limitations.into_iter().map(s))),
        ("relationship_coverage",Json::Null),("locations",Json::Arr(Vec::new())),("evidence_links",Json::Arr(Vec::new()))
    ]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every
    // verifier that reads the record back on one derivation, so the record
    // this producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(content)
}

pub(super) fn unbound_evidence(operation:&str,parameters:Json,provider:Json,normalized:Json,raw:Json,limitations:Vec<String>)->Json{
    let subject=object(vec![("identity",object(vec![("kind",s("unknown")),("reason",s("not-observed"))])),("name",Json::Null),("local_path",Json::Null)]);
    let content=object(vec![
        ("evidence_format",n(2)),("subject",subject),
        ("provider",provider),
        ("analysis_profile",Json::Null),("predicate_type",s("rea.command-observation")),("operation",s(operation)),
        ("parameters",parameters),("raw_result",raw),("normalized_result",normalized),("confidence",s("observed")),
        ("authority",s("shipped-artifact")),("environment",Json::Null),("limitations",arr(limitations.into_iter().map(s))),
        ("relationship_coverage",Json::Null),("locations",Json::Arr(Vec::new())),("evidence_links",Json::Arr(Vec::new()))
    ]);
    // The identifier is the canonical digest of the record's own semantic
    // fields, for the same reason the file record above is sealed.
    crate::evidence_bundle::seal_evidence_record(content)
}

pub(super) fn summary_evidence(mut complete:Json)->Json{
    let parent=crate::cdp_client::remember_evidence(&complete);
    let operation=complete.get("operation").ok().and_then(|v|v.text().ok()).unwrap_or("unknown").to_owned();
    let provider=complete.get("provider").ok().cloned().unwrap_or(Json::Null);
    let parameters=complete.get("parameters").ok().cloned().unwrap_or_else(||object(Vec::new()));
    let result=complete.get("normalized_result").ok().cloned().unwrap_or(Json::Null);
    let limitations=complete.get("limitations").ok().cloned().unwrap_or_else(||Json::Arr(Vec::new()));
    let subject=complete.get("subject").ok().cloned().unwrap_or(Json::Null);
    let identity=subject.get("identity").ok().cloned().unwrap_or(Json::Null);
    let artifact=object(vec![
        ("path",complete.get("caller_input_path").ok().cloned().unwrap_or_else(||subject.get("local_path").ok().cloned().unwrap_or(Json::Null))),
        ("sha256",identity.get("sha256").ok().cloned().unwrap_or(Json::Null)),
    ]);
    let mut summary_limitations=match limitations{Json::Arr(items)=>items,_=>Vec::new()};
    summary_limitations.push(s(format!("Complete command output is retained under parent Evidence {parent}.")));
    let normalized=object(vec![
        ("kind",s("summary")),("view",object(vec![("kind",s("summary"))])),
        ("parent_evidence_id",s(&parent)),("parent_digest",s(parent.strip_prefix("ev_").unwrap_or(&parent))),
        ("parent_operation",s(&operation)),("artifact",artifact),("source_provider",provider),
        ("source_analysis_profile_digest",Json::Null),
        ("source_parameters",parameters),("summary",result),
        ("coverage",object(vec![("status",s("complete-within-view")),("examined",n(1)),("total",n(1)),("next_offset",Json::Null),("exhausted",b(true))])),
        ("limitations",Json::Arr(summary_limitations)),
        ("unknowns",arr([s("This retained command observation does not establish current target state or global analysis coverage.")]))
    ]);
    if let Json::Obj(fields)=&mut complete{
        fields.insert("normalized_result".into(),normalized);
        fields.insert("raw_result".into(),object(vec![("parent_evidence_id",s(parent.clone()))]));
        fields.remove("evidence_id");
    }
    // The identifier is the canonical digest of the record's own semantic
    // fields, for the same reason the complete record is sealed.
    crate::evidence_bundle::seal_evidence_record(complete)
}

pub(super) fn command_summary(operation:&str,command:&str,stdout:&str,stderr:&str,exit_code:i32,completion:&str,truncated:bool,before_sha:&str,after_sha:&str)->Json{
    object(vec![("kind",s("command-observation")),("operation",s(operation)),("command",s(command)),
        ("stdout",s(stdout)),("stderr",s(stderr)),("exit_code",n(exit_code)),
        ("completion_status",s(completion)),("output_truncated",b(truncated)),
        ("artifact_sha256_before",s(before_sha)),("artifact_sha256_after",s(after_sha)),("artifact_changed",b(before_sha!=after_sha))])
}
