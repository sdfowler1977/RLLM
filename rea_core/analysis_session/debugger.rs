use super::*;
use crate::Json;
use std::collections::{BTreeMap,VecDeque};
use std::path::PathBuf;
use std::sync::{Arc,Mutex,OnceLock};
use std::sync::atomic::{AtomicBool,Ordering};

pub(super) fn call(tool:&str,args:&Json)->Result<Json,String>{
    match tool {
        "start_rizin_debug_session"=>{validate_start(args)?;start(args)},
        "rizin_debug_command"=>{validate_command(args)?;command(args)},
        "rizin_debug_session_status"=>{validate_session(args,tool)?;status(args)},
        "close_rizin_debug_session"=>{validate_session(args,tool)?;close(args)},
        _=>Err(format!("{tool} is not implemented by the debugger lane")),
    }
}

fn validate_start(args:&Json)->Result<(),String>{
    let map=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};
    if let Some(key)=map.keys().find(|x|!matches!(x.as_str(),"path"|"inferior_tty"|"backend")){return Err(format!("Unexpected argument {key}"));}
    for key in ["path","inferior_tty"]{let value=text(args,key).ok_or_else(||format!("{key} is required"))?;if value.is_empty()||has_nul(value){return Err(format!("{key} must be a non-empty path without NUL bytes"));}}
    if field(args,"backend").is_some()&&text(args,"backend").is_none(){return Err("backend must be text".into());}
    if text(args,"backend").is_some_and(str::is_empty){return Err("backend must be at least 1 character".into());}
    Ok(())
}
fn validate_command(args:&Json)->Result<(),String>{
    let map=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};if let Some(k)=map.keys().find(|x|!matches!(x.as_str(),"session_id"|"command")){return Err(format!("Unexpected argument {k}"));}
    let id=text(args,"session_id").ok_or("session_id is required")?;if !valid_uuid(id){return Err("session_id must be a UUID".into());}
    let command=text(args,"command").ok_or("command is required")?;if command.is_empty(){return Err("command must be at least 1 character".into());}if command.contains(['\r','\n']){return Err("A single command line is required".into());}Ok(())
}
fn validate_session(args:&Json,operation:&str)->Result<(),String>{let map=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};if let Some(k)=map.keys().find(|x|x.as_str()!="session_id"){return Err(format!("Unexpected argument {k}"));}let id=text(args,"session_id").ok_or("session_id is required")?;if !valid_uuid(id){return Err(format!("session_id must be a UUID for {operation}"));}Ok(())}
fn valid_uuid(value:&str)->bool{if value=="00000000-0000-0000-0000-000000000000"||value=="ffffffff-ffff-ffff-ffff-ffffffffffff"{return true;}let b=value.as_bytes();if b.len()!=36||[8,13,18,23].iter().any(|i|b[*i]!=b'-'){return false;}for(i,c)in b.iter().enumerate(){if [8,13,18,23].contains(&i){continue;}if !c.is_ascii_hexdigit(){return false;}if i==14&&!matches!(*c,b'1'..=b'8'){return false;}if i==19&&!matches!(*c,b'8'|b'9'|b'a'|b'A'|b'b'|b'B'){return false;}}true}

#[cfg(not(any(target_os="linux",target_os="windows")))]
fn start_unsupported(_args:&Json)->Result<Json,String>{
    error_result(capability_error(NATIVE_DEBUG_ENGINE_ID,"start_rizin_debug_session","Persistent debugger sessions require Linux /proc descriptor readback to verify inferior detachment and output routing."))
}

#[cfg(not(any(target_os="linux",target_os="windows")))]
fn start(args:&Json)->Result<Json,String>{start_unsupported(args)}

#[cfg(target_os="windows")]
fn start_windows_native(args:&Json)->Result<Json,String>{
    let path_value=text(args,"path").ok_or("path is required")?;
    let tty_value=text(args,"inferior_tty").ok_or("inferior_tty is required")?;
    let backend=text(args,"backend");
    if backend.is_some_and(|x|x!="native"&&x!="windows") {
        return error_result(capability_error(NATIVE_DEBUG_ENGINE_ID,"start_rizin_debug_session","The selected backend is not implemented by the native Windows debugger."));
    }
    let path=std::fs::canonicalize(path_value).map_err(|e|format!("Cannot open target {path_value}: {e}"))?;
    let metadata=std::fs::metadata(&path).map_err(|e|e.to_string())?;
    if !metadata.is_file(){return Err(format!("Target is not a regular file: {}",path.display()));}
    let image=binary::read(path.to_str().ok_or("Target path is not valid Unicode")?)?;
    let mut target=windows::Target::launch(&path,tty_value,image.architecture.clone(),image.bits)?;
    if let Err(error)=target.wait_for_stop(10_000){target.terminate();return Err(format!("Target did not enter its initial debugger stop: {error}"));}
    if target.exited{return Err(format!("Target exited during debugger startup with status {}.",target.exit_code.unwrap_or(0)));}
    let bytes=std::fs::read(&path).map_err(|e|{target.terminate();e.to_string()})?;
    let digest=crate::cdp_client::sha256_hex(&bytes);
    let id=uuid();
    let tty=PathBuf::from(target.tty_name.clone());
    let session=Session{id:id.clone(),pid:target.pid as i32,path,tty,target_sha256:digest,backend:backend.map(str::to_owned),architecture:image.architecture.clone(),bits:image.bits,little_endian:image.little_endian,state:"ready".into(),closed_reason:None,output:VecDeque::new(),output_truncated:false,invalid_utf8:Arc::new(AtomicBool::new(false)),child:None,target_exited:false,cwd:None,windows:Some(target)};
    sessions().lock().unwrap_or_else(|e|e.into_inner()).insert(id.clone(),session);
    Ok(object(vec![("session_id",s(id)),("backend",backend.map(s).unwrap_or(Json::Null))]))
}


fn absolute_local_path(value:&str)->bool{
    // Node path.isAbsolute, which is what the original catalog uses after the
    // absolute-path regex. On Windows a leading '/' or '\\' is absolute, so
    // root-relative /audit-target is admitted. Rust Path::is_absolute is not:
    // it requires a disk or UNC prefix and rejects those paths.
    let bytes=value.as_bytes();
    if bytes.is_empty(){return false;}
    #[cfg(windows)]
    {
        bytes[0]==b'/'||bytes[0]==b'\\'||(bytes.len()>=3&&bytes[0].is_ascii_alphabetic()&&bytes[1]==b':'&&matches!(bytes[2],b'/'|b'\\'))
    }
    #[cfg(not(windows))]
    {
        bytes[0]==b'/'
    }
}

fn rejected_absolute_paths(args:&Json)->Option<Json>{
    let mut names=Vec::new();
    for key in ["path","inferior_tty"]{
        if let Some(value)=text(args,key){
            if !value.is_empty() && !absolute_local_path(value){names.push(key);}
        }
    }
    if names.is_empty(){return None;}
    let operation="start_rizin_debug_session";
    let remediation=format!("Read the declared input schema or CLI usage for {operation}; if using MCP and the catalog may be stale, call tools/list. Correct the listed fields, then retry. Do not repeat the unchanged call.");
    let issues=names.into_iter().map(|name|object(vec![
        ("path",Json::Arr(vec![s(name)])),
        ("reason",s("invalid_format")),
        ("message",s("must be an absolute local filesystem path")),
        ("expected",s("regex")),
    ]));
    Some(object(vec![("error",object(vec![
        ("code",s("invalid_request")),("category",s("invalid_input")),
        ("message",s(format!("The arguments for MCP tool {operation} do not match its advertised input schema."))),
        ("retryable",b(false)),
        ("remediation",object(vec![("action",s(&remediation))])),
        ("recovery",object(vec![("kind",s("inspect_input_contract")),("operation",s(operation))])),
        ("details",object(vec![("operation",s(operation)),("issues",arr(issues))])),
    ]))]))
}

#[cfg(any(target_os="linux",target_os="windows"))]
fn start(args:&Json)->Result<Json,String>{
    // The original catalog rejects a relative target or TTY before the tool
    // runs. Apply that rejection here, ahead of the host capability refusal,
    // while the clone catalog still advertises only a NUL check.
    if let Some(error)=rejected_absolute_paths(args){return error_result(error);}
    // The session is driven by the host's own debug facilities: ptrace on
    // Linux and the Win32 debug API on Windows. No external debugger program
    // is launched, configured, or consulted.
    #[cfg(target_os="linux")]
    let result=start_linux_native(args);
    #[cfg(target_os="windows")]
    let result=start_windows_native(args);
    result
}

#[cfg(target_os="linux")]
fn start_linux_native(args:&Json)->Result<Json,String>{
    let allowed=["path","inferior_tty","backend"];
    let fields=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};
    if let Some(k)=fields.keys().find(|k|!allowed.contains(&k.as_str())){return Err(format!("Unexpected argument {k}"));}
    let raw_path=text(args,"path").ok_or("path is required")?;
    let tty=text(args,"inferior_tty").ok_or("inferior_tty is required")?;
    if raw_path.is_empty()||has_nul(raw_path){return Err("path must be a non-empty path without NUL bytes".into());}
    if tty.is_empty()||has_nul(tty){return Err("inferior_tty must be a non-empty path without NUL bytes".into());}
    let backend=text(args,"backend");if backend.is_some_and(|x|x.is_empty()){return Err("backend must be at least 1 character".into());}
    if backend.is_some_and(|x|x!="native"&&x!="ptrace"){return error_result(capability_error(NATIVE_DEBUG_ENGINE_ID,"start_rizin_debug_session","The selected backend is not implemented by the native Linux debugger."));}
    let path=std::fs::canonicalize(raw_path).map_err(|e|format!("Cannot open target {raw_path}: {e}"))?;
    let metadata=std::fs::metadata(&path).map_err(|e|e.to_string())?;if !metadata.is_file(){return Err(format!("Target is not a regular file: {}",path.display()));}
    let tty_path=std::fs::canonicalize(tty).map_err(|e|format!("Cannot use selected terminal {tty}: {e}"))?;
    let tty_file=std::fs::OpenOptions::new().read(true).write(true).open(&tty_path).map_err(|e|format!("Cannot use selected terminal {}: {e}",tty_path.display()))?;
    let tty_meta=tty_file.metadata().map_err(|e|e.to_string())?;
    if !is_terminal(tty_file.as_raw_fd())||!tty_meta.file_type().is_char_device(){return Err("The selected inferior_tty is not a character TTY.".into());}
    let stdin=tty_file.try_clone().map_err(|e|e.to_string())?;
    let stdout=tty_file.try_clone().map_err(|e|e.to_string())?;
    use std::os::unix::process::CommandExt;
    use std::process::{Command,Stdio};
    let mut child_cmd=Command::new(&path);
    child_cmd.stdin(Stdio::from(stdin)).stdout(Stdio::from(stdout)).stderr(Stdio::from(tty_file));
    unsafe{child_cmd.pre_exec(||{if linux::ptrace(linux::PTRACE_TRACEME,0,std::ptr::null_mut(),std::ptr::null_mut())<0{return Err(std::io::Error::last_os_error());}Ok(())});}
    let child=child_cmd.spawn().map_err(|e|format!("Unable to start target {}: {e}",path.display()))?;
    let pid=child.id() as i32;
    let stop=linux::wait_stop(pid,10_000).map_err(|e|{let _=unsafe{linux::ptrace(linux::PTRACE_DETACH,pid,std::ptr::null_mut(),std::ptr::null_mut())};format!("Target did not enter its initial debugger stop: {e}")})?;
    if stop.exited {return Err("Target exited during debugger startup.".into());}
    // The target must keep all three standard streams on the caller-selected TTY.
    if !linux::streams_match(pid,&tty_path){let _=unsafe{linux::ptrace(linux::PTRACE_DETACH,pid,std::ptr::null_mut(),std::ptr::null_mut())};return Err("The target's standard streams could not be verified on the selected TTY; it was detached.".into());}
    let bytes=std::fs::read(&path).map_err(|e|e.to_string())?;
    let digest=crate::cdp_client::sha256_hex(&bytes);
    let (architecture,bits,little_endian)=match binary::read(path.to_str().ok_or("Target path is not valid Unicode")?){Ok(image)=>(image.architecture,image.bits,image.little_endian),Err(_)=>(String::new(),0,false)};
    let id=uuid();
    let session=Session{id:id.clone(),pid,path:path.clone(),tty:tty_path.clone(),target_sha256:digest,backend:backend.map(str::to_owned),architecture,bits,little_endian,state:"ready".into(),closed_reason:None,output:VecDeque::new(),output_truncated:false,invalid_utf8:Arc::new(AtomicBool::new(false)),child:Some(child),target_exited:false,cwd:None,#[cfg(windows)] windows:None,#[cfg(target_os="linux")]breakpoints:BTreeMap::new()};
    sessions().lock().unwrap_or_else(|e|e.into_inner()).insert(id.clone(),session);
    Ok(object(vec![("session_id",s(id)),("backend",backend.map(s).unwrap_or(Json::Null))]))
}

#[cfg(any(target_os="linux",target_os="windows"))]
fn command(args:&Json)->Result<Json,String>{
    // The command runs inside this process against the native debug backend
    // that owns the target. No external debugger program is contacted.
    #[cfg(target_os="linux")]
    let result=command_linux_native(args);
    #[cfg(target_os="windows")]
    let result=command_windows_native(args);
    result
}


fn status(args:&Json)->Result<Json,String>{
    #[cfg(target_os="linux")]
    let result=status_linux_native(args);
    #[cfg(target_os="windows")]
    let result=status_windows_native(args);
    #[cfg(not(any(target_os="linux",target_os="windows")))]
    let result=status_unsupported(args);
    result
}

fn close(args:&Json)->Result<Json,String>{
    #[cfg(target_os="linux")]
    let result=close_linux_native(args);
    #[cfg(target_os="windows")]
    let result=close_windows_native(args);
    #[cfg(not(any(target_os="linux",target_os="windows")))]
    let result=close_unsupported(args);
    result
}

#[cfg(not(any(target_os="linux",target_os="windows")))]
fn command(args:&Json)->Result<Json,String>{let id=text(args,"session_id").unwrap_or("");error_result(missing_session("rizin_debug_command",id))}

#[cfg(target_os="windows")]
fn command_windows_native(args:&Json)->Result<Json,String>{
    let id=text(args,"session_id").ok_or("session_id is required")?;
    let cmd=text(args,"command").ok_or("command is required")?;
    let mut guard=sessions().lock().unwrap_or_else(|e|e.into_inner());
    let Some(session)=guard.get_mut(id)else{return error_result(missing_session("rizin_debug_command",id));};
    if session.state!="ready"{return error_result(stopped_session("rizin_debug_command",session));}
    let result=run_windows_debug_command(session,cmd.trim());
    let (stdout,completion)=match result{Ok(value)=>value,Err(error)=>(format!("ERROR: {error}"),"complete")};
    if session.windows.as_ref().is_some_and(|target|target.exited){session.target_exited=true;session.state="closed".into();session.closed_reason=Some("process-exited".into());}
    retain_output(session,&stdout);
    let output_truncated=session.output_truncated;
    let normalized=object(vec![("command",s(cmd)),("output",s(&stdout)),("output_scope",s("command_and_interleaved_session_output")),("output_truncated",b(output_truncated)),
        ("completion_status",s(if output_truncated{"unknown"}else{completion})),("backend",session.backend.clone().map(s).unwrap_or(Json::Null))]);
    let raw=object(vec![("stdout",s(&stdout)),("stderr",s("")),("completion_status",s(if output_truncated{"unknown"}else{completion}))]);
    Ok(session_evidence(session,&normalized,raw,cmd))
}

#[cfg(target_os="linux")]
fn command_linux_native(args:&Json)->Result<Json,String>{
    let allowed=["session_id","command"];
    let fields=match args{Json::Obj(m)=>m,_=>return Err("Expected object".into())};if let Some(k)=fields.keys().find(|k|!allowed.contains(&k.as_str())){return Err(format!("Unexpected argument {k}"));}
    let id=text(args,"session_id").ok_or("session_id is required")?;let cmd=text(args,"command").ok_or("command is required")?;
    if cmd.is_empty(){return Err("command must be at least 1 character".into());}if cmd.contains(['\n','\r']){return Err("A single command line is required".into());}
    let mut guard=sessions().lock().unwrap_or_else(|e|e.into_inner());let Some(session)=guard.get_mut(id)else{return error_result(missing_session("rizin_debug_command",id));};
    if session.state!="ready"{return error_result(stopped_session("rizin_debug_command",session));}
    let command=cmd.trim();let result=run_debug_command(session,command);
    let (stdout,completion)=match result{Ok((out,done))=>(out,done),Err(e)=>{let message=format!("ERROR: {e}");(message,"complete")}};
    retain_output(session,&stdout);
    let output_truncated=session.output_truncated;
    let normalized=object(vec![("command",s(cmd)),("output",s(&stdout)),("output_scope",s("command_and_interleaved_session_output")),("output_truncated",b(output_truncated)),
        ("completion_status",s(if output_truncated{"unknown"}else{completion})),("backend",session.backend.clone().map(s).unwrap_or(Json::Null))]);
    let raw=object(vec![("stdout",s(&stdout)),("stderr",s("")),("completion_status",s(if output_truncated{"unknown"}else{completion}))]);
    Ok(session_evidence(session,&normalized,raw,cmd))
}

#[cfg(not(any(target_os="linux",target_os="windows")))]
fn status_unsupported(args:&Json)->Result<Json,String>{let id=text(args,"session_id").unwrap_or("");error_result(missing_session("rizin_debug_session_status",id))}

#[cfg(target_os="windows")]
fn status_windows_native(args:&Json)->Result<Json,String>{let id=text(args,"session_id").ok_or("session_id is required")?;let guard=sessions().lock().unwrap_or_else(|e|e.into_inner());let Some(session)=guard.get(id)else{return error_result(missing_session("rizin_debug_session_status",id));};Ok(status_json(session))}

#[cfg(target_os="linux")]
fn status_linux_native(args:&Json)->Result<Json,String>{
    let id=text(args,"session_id").ok_or("session_id is required")?;let guard=sessions().lock().unwrap_or_else(|e|e.into_inner());let Some(session)=guard.get(id)else{return error_result(missing_session("rizin_debug_session_status",id));};
    Ok(status_json(session))
}

#[cfg(not(any(target_os="linux",target_os="windows")))]
fn close_unsupported(args:&Json)->Result<Json,String>{let id=text(args,"session_id").unwrap_or("");error_result(missing_session("close_rizin_debug_session",id))}

#[cfg(target_os="windows")]
fn close_windows_native(args:&Json)->Result<Json,String>{
    let id=text(args,"session_id").ok_or("session_id is required")?;
    let mut guard=sessions().lock().unwrap_or_else(|e|e.into_inner());
    let Some(session)=guard.get_mut(id)else{return error_result(missing_session("close_rizin_debug_session",id));};
    if let Some(target)=session.windows.as_mut(){target.detach()?;}
    guard.remove(id);
    Ok(object(vec![("target_state",s("unknown"))]))
}

#[cfg(target_os="linux")]
fn close_linux_native(args:&Json)->Result<Json,String>{
    let id=text(args,"session_id").ok_or("session_id is required")?;let mut guard=sessions().lock().unwrap_or_else(|e|e.into_inner());let Some(session)=guard.get_mut(id)else{return error_result(missing_session("close_rizin_debug_session",id));};
    if !session.target_exited && session.state=="ready" {
        if !linux::streams_match(session.pid,&session.tty){return Err("The inferior's output sinks no longer match the verified caller-selected TTY; the debugger was kept open.".into());}
        linux::restore_all_breakpoints(session)?;
        if unsafe{linux::ptrace(linux::PTRACE_DETACH,session.pid,std::ptr::null_mut(),std::ptr::null_mut())}<0{return Err(format!("Unable to detach inferior: {}",std::io::Error::last_os_error()));}
    }
    guard.remove(id);Ok(object(vec![("target_state",s("unknown"))]))
}

#[cfg(target_os="linux")]
struct LinuxBreakpoint{original:Vec<u8>,trap:Vec<u8>,enabled:bool}
struct Session{id:String,pid:i32,path:PathBuf,tty:PathBuf,target_sha256:String,backend:Option<String>,architecture:String,bits:u8,little_endian:bool,state:String,closed_reason:Option<String>,output:VecDeque<String>,output_truncated:bool,invalid_utf8:Arc<AtomicBool>,child:Option<std::process::Child>,target_exited:bool,cwd:Option<PathBuf>,#[cfg(windows)] windows:Option<windows::Target>,#[cfg(target_os="linux")]breakpoints:BTreeMap<u64,LinuxBreakpoint>}
fn sessions()->&'static Mutex<BTreeMap<String,Session>>{static S:OnceLock<Mutex<BTreeMap<String,Session>>>=OnceLock::new();S.get_or_init(||Mutex::new(BTreeMap::new()))}
fn status_json(ses:&Session)->Json{
    // The native engine keeps one bounded output history for the session. It
    // has no second diagnostic stream, so no diagnostic bytes are discarded.
    let recent_output=ses.output.iter().cloned().collect::<Vec<_>>();
    let mut fields=vec![("session_id",s(&ses.id)),("state",s(&ses.state)),("inferior_tty",s(ses.tty.display().to_string())),("recent_output",arr(recent_output.into_iter().map(s))),
        ("recent_output_truncated",b(ses.output_truncated)),("diagnostics_truncated",b(false)),("output_invalid_utf8",b(ses.invalid_utf8.load(Ordering::Relaxed)))];
    if let Some(reason)=&ses.closed_reason{fields.push(("closed_reason",s(reason)));fields.push(("closed_reason_code",s(reason_code(reason))));}object(fields)
}
fn reason_code(reason:&str)->&'static str{if reason.contains("exit"){"process-exited"}else if reason.contains("deadline")||reason.contains("command"){"command-deadline"}else{"stopped"}}
fn retain_output(ses:&mut Session,output:&str){if output.is_empty(){return;}ses.output.push_back(output.to_owned());while ses.output.len()>64{ses.output.pop_front();ses.output_truncated=true;}}
fn stopped_session(operation:&str,ses:&Session)->Json{
    let reason=ses.closed_reason.clone().unwrap_or_else(||"The debugger session has stopped.".into());
    let code=reason_code(&reason);
    let message=format!("The debug session stopped and accepts no more commands. {reason}");
    let remediation="Call close_rizin_debug_session with this session_id to release the stopped session, then call start_rizin_debug_session to begin a new one. Earlier commands may have changed the target, so confirm their effects before repeating them.";
    object(vec![("error",object(vec![
        ("code",s("capability_unavailable")),("category",s("session_stopped")),("message",s(message)),("retryable",b(false)),
        ("remediation",object(vec![("action",s(remediation))])),
        ("details",object(vec![
            ("engine_id",s(NATIVE_DEBUG_ENGINE_ID)),("operation",s(operation)),("reason",s(reason)),
            ("diagnostics",object(vec![("session_stop",s(code))])),
        ])),
    ]))])
}
fn session_evidence(session:&Session,result:&Json,raw:Json,command:&str)->Json{
    let target=object(vec![("kind",s("file")),("sha256",s(&session.target_sha256)),("format",s("binary")),("architecture",evidence_architecture(&session.architecture,session.bits)),("selection",Json::Null)]);
    let identity=object(vec![("kind",s("session")),("session_kind",s("rizin")),("id",s(&session.id)),("target",target)]);
    let subject=object(vec![("identity",identity),("name",Json::Null),("local_path",Json::Null)]);
    let params=object(vec![("session_id",s(&session.id)),("command",s(command)),("inferior_tty",s(session.tty.display().to_string()))]);
    let value=object(vec![("evidence_format",n(2)),("subject",subject),("provider",object(vec![("id",s(NATIVE_DEBUG_ENGINE_ID)),("name",s(NATIVE_DEBUG_ENGINE_NAME)),("version",s("1"))])),
        ("analysis_profile",Json::Null),("predicate_type",s("rea.debugger.command-observation")),("operation",s("rizin_debug_command")),("parameters",params),
        ("raw_result",raw),("normalized_result",result.clone()),("confidence",s("observed")),("authority",s("controlled-replay")),("environment",Json::Null),
        ("limitations",arr([s("The target identity is the file hashed at debugger startup; native debugger commands can change the current target."),
            s("The command ran inside this process against the native debug backend; commands outside the native command set are refused and no external debugger program is contacted.")])),
        ("relationship_coverage",Json::Null),("locations",Json::Arr(Vec::new())),("evidence_links",Json::Arr(Vec::new()))]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(value)
}

/// The evidence schema admits a fixed architecture vocabulary. Map the
/// target's own architecture name onto it and report null when the native
/// debugger does not model the target.
fn evidence_architecture(architecture:&str,bits:u8)->Json{
    if bits==0{return Json::Null;}
    let normalized=architecture.to_ascii_lowercase().replace('-',"_");
    match normalized.as_str(){"x86_64"=>s("x86_64"),"x86"=>s("x86"),"i386"=>s("x86"),"aarch64"=>s("arm64"),"arm64"=>s("arm64"),"arm"=>s("arm"),_=>Json::Null}
}

/// The native debug engine that owns every session. It runs inside this
/// process against the host's own debug facilities.
const NATIVE_DEBUG_ENGINE_ID:&str="rea-native-debugger";
const NATIVE_DEBUG_ENGINE_NAME:&str="REA native debugger";
/// The bounded command surface. Every command runs in-process; none of them
/// starts, configures, or contacts an external debugger program.
const NATIVE_DEBUG_COMMAND_HELP:&str="\
Native debug commands:
  ? | help                    show this command set
  i | info                    session identity, target, and state
  dr | regs | registers       target register state
  pc                          target instruction pointer
  px [count][@address]        read target memory as a hex dump
  pd [count][@address]        disassemble target memory
  wx <hexbytes>[@address]     write bytes into target memory
  db [address]                set a software breakpoint, or list them
  dbd <address>               remove a software breakpoint
  ds | step                   execute one instruction
  dc | cont | continue        resume the target until the next stop
  dm | map                    target memory map
";
/// The command set as the console reports it.
///
/// The memory and control statements are the engine's own; the file and
/// network statements are the ones the shared console module answers.
#[cfg(any(target_os="linux",target_os="windows"))]
fn native_debug_command_help()->String{
    let mut text=NATIVE_DEBUG_COMMAND_HELP.to_owned();
    text.push_str("File and network statements, run in this process without starting a program:\n");
    text.push_str(&crate::debug_console::statement_help());
    text.push_str("A listing shows at most 512 entries, a read at most 65536 bytes and a name resolution at most 32 addresses, each reporting the true total it saw; a fetch is refused past 65536 bytes or 5 redirects and a connection attempt past 10 seconds.\n");
    text
}
#[cfg(any(target_os="linux",target_os="windows"))]
const NATIVE_CONTINUE_TIMEOUT_MS:u64=30_000;

/// Split one command line into its verb and its argument text.
#[cfg(any(target_os="linux",target_os="windows"))]
fn split_debug_command(command:&str)->(String,String){
    let trimmed=command.trim();
    match trimmed.split_once(char::is_whitespace){
        Some((verb,rest))=>(verb.to_ascii_lowercase(),rest.trim().to_owned()),
        None=>(trimmed.to_ascii_lowercase(),String::new()),
    }
}

/// Parse a debugger address in either hexadecimal (`0x1000`) or decimal form.
#[cfg(any(target_os="linux",target_os="windows"))]
fn parse_debug_address(value:&str)->Result<u64,String>{
    let text=value.trim();
    if text.is_empty(){return Err("a debugger address is required".into());}
    if let Some(digits)=text.strip_prefix("0x").or_else(||text.strip_prefix("0X")){
        return u64::from_str_radix(digits,16).map_err(|_|"the debugger address is not hexadecimal".to_string());
    }
    text.parse::<u64>().map_err(|_|"the debugger address is not a number".to_string())
}

/// Parse the rizin-style `[count][@address]` argument. A statement that
/// carries no address uses the caller's fallback address.
#[cfg(any(target_os="linux",target_os="windows"))]
fn debug_arguments(rest:&str,default_count:usize,default_address:u64)->Result<(usize,u64),String>{
    let trimmed=rest.trim();
    if trimmed.is_empty(){return Ok((default_count,default_address));}
    if trimmed.contains('@')||trimmed.split_whitespace().any(|token|token.starts_with("0x")||token.starts_with("0X")){
        return debug_read_args(trimmed,default_count);
    }
    let mut count=default_count;
    for token in trimmed.split_whitespace(){
        if token.is_empty()||!token.chars().all(|c|c.is_ascii_digit()){return Err(format!("the debugger argument {token} is not a count"));}
        count=token.parse::<usize>().map_err(|_|"the debugger count is not a number".to_string())?;
    }
    Ok((count.clamp(1,8192),default_address))
}

/// Parse a hexadecimal byte string for a memory write.
#[cfg(any(target_os="linux",target_os="windows"))]
fn debug_hex_bytes(value:&str)->Result<Vec<u8>,String>{
    let cleaned:String=value.chars().filter(|c|!c.is_whitespace()&&*c!=','&&*c!=':').collect();
    if cleaned.is_empty()||cleaned.len()%2!=0{return Err("the debugger byte string must hold an even number of hexadecimal digits".into());}
    if cleaned.len()>8192{return Err("the debugger byte string is limited to 4096 bytes".into());}
    let mut bytes=Vec::with_capacity(cleaned.len()/2);
    for pair in cleaned.as_bytes().chunks_exact(2){
        let text=std::str::from_utf8(pair).map_err(|_|"the debugger byte string is not hexadecimal".to_string())?;
        bytes.push(u8::from_str_radix(text,16).map_err(|_|"the debugger byte string is not hexadecimal".to_string())?);
    }
    Ok(bytes)
}

/// Split a memory write statement into its address and its byte string.
#[cfg(any(target_os="linux",target_os="windows"))]
fn split_write_arguments(rest:&str)->Result<(String,String),String>{
    let trimmed=rest.trim();
    let (before,after)=match trimmed.split_once('@'){Some((a,b))=>(a.trim().to_owned(),Some(b.trim().to_owned())),None=>(trimmed.to_owned(),None)};
    let mut tokens=before.split_whitespace();
    let bytes_text=tokens.next().ok_or("the debugger byte string is required")?.to_owned();
    let address_text=match after{Some(value)=>Some(value),None=>tokens.next().map(str::to_owned)}.ok_or("a debugger address is required")?;
    Ok((address_text,bytes_text))
}

/// The facts the native engine can state about its own session.
#[cfg(any(target_os="linux",target_os="windows"))]
fn debug_session_info(session:&Session)->String{
    format!("session {}\npid {}\ntarget {}\narchitecture {}\nbits {}\nendianness {}\nstate {}\nbackend {}",session.id,session.pid,session.path.display(),session.architecture,session.bits,if session.little_endian{"little-endian"}else{"big-endian"},session.state,session.backend.clone().unwrap_or_else(||"native".into()))
}

#[cfg(target_os="linux")]
fn run_debug_command(session:&mut Session,command:&str)->Result<(String,&'static str),String>{
    let (verb,rest)=split_debug_command(command);
    // The file and network statements are answered by the shared console
    // module. They run in this process and start no program.
    if crate::debug_console::is_statement(&verb){
        return Ok((crate::debug_console::terminate(crate::debug_console::run(&verb,&rest,&mut session.cwd)?),"complete"));
    }
    // The shell statement and the `!` shell escape run through the
    // first-party shell executor; no sh process starts.
    if verb.starts_with('!')||verb=="shell"{
        let arg=if let Some(after_bang)=command.trim().strip_prefix('!'){
            after_bang.trim().to_owned()
        }else{
            rest.trim().to_owned()
        };
        if arg.is_empty(){return Ok(("A shell command is required.\n".to_owned(),"complete"));}
        return Ok((crate::debug_session::engine::shell_executor::run(&arg,session.cwd.as_deref()),"complete"));
    }
    match verb.as_str(){
        "help"|"?"|"?v"=>Ok((native_debug_command_help(),"complete")),
        "info"|"i"=>Ok((debug_session_info(session),"complete")),
        "regs"|"registers"|"dr"=>Ok((linux::registers(session.pid)?,"complete")),
        "pc"=>Ok((format!("0x{:x}",linux::instruction_pointer(session.pid)?),"complete")),
        "px"|"memory"=>{let (count,address)=debug_arguments(&rest,64,linux::instruction_pointer(session.pid)?)?;let bytes=linux::read_memory(session.pid,address,count)?;Ok((hex_dump(address,&bytes),"complete"))},
        "pd"|"disassemble"=>{let (count,address)=debug_arguments(&rest,16,linux::instruction_pointer(session.pid)?)?;let length=count.saturating_mul(8).clamp(4,8192);let bytes=linux::read_memory(session.pid,address,length)?;Ok((decode_memory(&bytes,address,&session.architecture,session.bits,count),"complete"))},
        "wx"|"write-memory"=>{let (address_text,bytes_text)=split_write_arguments(&rest)?;let address=parse_debug_address(&address_text)?;let bytes=debug_hex_bytes(&bytes_text)?;linux::write_memory(session.pid,address,&bytes)?;Ok((format!("wrote {} bytes at 0x{address:x}",bytes.len()),"complete"))},
        "db"|"break"|"bp"=>{if rest.trim().is_empty(){return Ok((debug_breakpoint_list(session),"complete"));}let address=parse_debug_address(rest.trim())?;set_linux_breakpoint(session,address)?;Ok((format!("breakpoint set at 0x{address:x}"),"complete"))},
        "dbd"|"delete"|"unbreak"=>{let address=parse_debug_address(rest.trim())?;remove_linux_breakpoint(session,address)?;Ok((format!("breakpoint removed at 0x{address:x}"),"complete"))},
        "ds"|"step"|"si"=>{let stop=step_linux(session)?;Ok((describe_linux_stop(session,&stop)?,"complete"))},
        "dc"|"cont"|"continue"|"c"=>Ok(linux_continue(session)?),
        "dm"|"map"|"memory-map"=>Ok((linux_memory_map(session.pid)?,"complete")),
        other=>Err(format!("the native debug command set does not implement {other}")),
    }
}

/// Report where the target stopped and record its exit when it ended.
#[cfg(target_os="linux")]
fn describe_linux_stop(session:&mut Session,stop:&linux::Stop)->Result<String,String>{
    if stop.exited{mark_linux_exited(session,stop);return Ok(format!("the target exited with status {}",stop.status));}
    let pc=linux::instruction_pointer(session.pid)?;
    Ok(format!("stopped at pc 0x{pc:x} (signal {})",stop.signal))
}

/// Resume the target until the next stop. A breakpoint stop leaves the trap
/// byte removed at the current instruction, so the target steps over it once
/// and the breakpoint is armed again before the resume.
#[cfg(target_os="linux")]
fn linux_continue(session:&mut Session)->Result<(String,&'static str),String>{
    if session.target_exited{return Err("the target process has exited".into());}
    if disabled_breakpoint_at_current_pc(session)?{
        let pc=linux::instruction_pointer(session.pid)?;
        let stop=linux_step_over_breakpoint(session,pc)?;
        if stop.exited{mark_linux_exited(session,&stop);return Ok((format!("the target exited with status {}",stop.status),"complete"));}
    }
    if unsafe{linux::ptrace(linux::PTRACE_CONT,session.pid,std::ptr::null_mut(),std::ptr::null_mut())}<0{return Err(format!("the target could not be resumed: {}",std::io::Error::last_os_error()));}
    let stop=match linux::wait_stop(session.pid,NATIVE_CONTINUE_TIMEOUT_MS){
        Ok(stop)=>stop,
        Err(error)=>{let note=detach_linux_after_timeout(session).unwrap_or_else(|reason|format!("the target could not be detached: {reason}"));return Ok((format!("the target did not stop within {NATIVE_CONTINUE_TIMEOUT_MS} ms ({error}); {note}"),"unknown"));},
    };
    if stop.exited{mark_linux_exited(session,&stop);return Ok((format!("the target exited with status {}",stop.status),"complete"));}
    if stop.signal==5{
        if let Some(address)=handle_linux_breakpoint_stop(session,&stop)?{return Ok((format!("stopped at breakpoint 0x{address:x}"),"complete"));}
    }
    let pc=linux::instruction_pointer(session.pid)?;
    Ok((format!("stopped at pc 0x{pc:x} (signal {})",stop.signal),"complete"))
}

/// The software breakpoints the native Linux engine has armed.
#[cfg(target_os="linux")]
fn debug_breakpoint_list(session:&Session)->String{
    if session.breakpoints.is_empty(){return "no software breakpoints are set".into();}
    session.breakpoints.iter().map(|(address,bp)|format!("0x{address:x} {}",if bp.enabled{"enabled"}else{"disabled"})).collect::<Vec<_>>().join("\n")
}

/// The target's memory map, read from the kernel's own mapping table.
#[cfg(target_os="linux")]
fn linux_memory_map(pid:i32)->Result<String,String>{
    let text=std::fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|e|format!("the target memory map could not be read: {e}"))?;
    let mut rows=Vec::new();
    for line in text.lines(){
        if rows.len()>=8192{rows.push("... the memory map was bounded ...".to_string());break;}
        let mut fields=line.split_whitespace();
        let Some(range)=fields.next()else{continue};
        let permissions=fields.next().unwrap_or("");
        let offset=fields.next().unwrap_or("0");
        let device=fields.next().unwrap_or("");
        let inode=fields.next().unwrap_or("0");
        let path=fields.next().unwrap_or("");
        let Some((start,end))=range.split_once('-')else{continue};
        let (Ok(start),Ok(end))=(u64::from_str_radix(start,16),u64::from_str_radix(end,16))else{continue};
        rows.push(format!("0x{start:016x} 0x{end:016x} {permissions} {offset} {device} {inode} {path}"));
    }
    Ok(format!("start              end                perm  offset  device  inode  path\n{}",rows.join("\n")))
}

#[cfg(target_os="linux")]
fn linux_breakpoint_bytes(session:&Session)->Result<Vec<u8>,String>{
    let image=binary::read(session.path.to_str().ok_or("Target path is not valid Unicode")?)?;
    if image.architecture.contains("x86")||image.architecture=="i386"{Ok(vec![0xcc])}
    else if image.architecture.contains("aarch64")||image.architecture.contains("arm64"){
        Ok(if image.little_endian{vec![0x00,0x00,0x20,0xd4]}else{vec![0xd4,0x20,0x00,0x00]})
    }else{Err(format!("software breakpoints are not implemented for {}",image.architecture))}
}

#[cfg(target_os="linux")]
fn set_linux_breakpoint(session:&mut Session,address:u64)->Result<(),String>{
    if session.breakpoints.contains_key(&address){return Ok(());}
    let trap=linux_breakpoint_bytes(session)?;
    let original=linux::read_memory(session.pid,address,trap.len())?;
    if original.len()!=trap.len(){return Err(format!("only {} of {} original breakpoint bytes could be read",original.len(),trap.len()));}
    if original==trap{return Err(format!("address 0x{address:x} already contains the target's breakpoint instruction"));}
    linux::write_memory(session.pid,address,&trap)?;
    session.breakpoints.insert(address,LinuxBreakpoint{original,trap,enabled:true});
    Ok(())
}

#[cfg(target_os="linux")]
fn remove_linux_breakpoint(session:&mut Session,address:u64)->Result<(),String>{
    let bp=session.breakpoints.get(&address).ok_or_else(||format!("no breakpoint is set at 0x{address:x}"))?;
    if bp.enabled{
        if linux::read_memory(session.pid,address,bp.trap.len())?!=bp.trap{return Err(format!("breakpoint bytes at 0x{address:x} changed; refusing to overwrite them"));}
        linux::write_memory(session.pid,address,&bp.original)?;
    }
    session.breakpoints.remove(&address);
    Ok(())
}

#[cfg(target_os="linux")]
fn linux_step_over_breakpoint(session:&mut Session,address:u64)->Result<linux::Stop,String>{
    let Some(initial)=session.breakpoints.get(&address)else{return Err("breakpoint state disappeared".into());};
    let was_enabled=initial.enabled;
    if was_enabled{
        let current=linux::read_memory(session.pid,address,initial.trap.len())?;
        if current!=initial.trap{return Err(format!("breakpoint bytes at 0x{address:x} changed; refusing to step over them"));}
        linux::write_memory(session.pid,address,&initial.original)?;
        linux::set_instruction_pointer(session.pid,address)?;
        if let Some(bp)=session.breakpoints.get_mut(&address){bp.enabled=false;}
    }
    if unsafe{linux::ptrace(linux::PTRACE_SINGLESTEP,session.pid,std::ptr::null_mut(),std::ptr::null_mut())}<0{
        if was_enabled{let bp=session.breakpoints.get(&address).ok_or("breakpoint state disappeared")?;linux::write_memory(session.pid,address,&bp.trap)?;if let Some(bp)=session.breakpoints.get_mut(&address){bp.enabled=true;}}
        return Err(std::io::Error::last_os_error().to_string());
    }
    let stop=linux::wait_stop(session.pid,5_000)?;
    if !stop.exited{
        let bp=session.breakpoints.get(&address).ok_or("breakpoint state disappeared")?;
        if linux::read_memory(session.pid,address,bp.original.len())?!=bp.original{return Err(format!("instruction at 0x{address:x} changed while stepping over the breakpoint"));}
        linux::write_memory(session.pid,address,&bp.trap)?;
        if let Some(bp)=session.breakpoints.get_mut(&address){bp.enabled=true;}
    }
    Ok(stop)
}

#[cfg(target_os="linux")]
fn step_linux(session:&mut Session)->Result<linux::Stop,String>{
    let pc=linux::instruction_pointer(session.pid)?;
    if session.breakpoints.contains_key(&pc){return linux_step_over_breakpoint(session,pc);}
    linux::single_step(session.pid,5_000)
}

#[cfg(target_os="linux")]
fn disabled_breakpoint_at_current_pc(session:&Session)->Result<bool,String>{
    let pc=linux::instruction_pointer(session.pid)?;
    Ok(session.breakpoints.get(&pc).is_some_and(|bp|!bp.enabled))
}

#[cfg(target_os="linux")]
fn handle_linux_breakpoint_stop(session:&mut Session,stop:&linux::Stop)->Result<Option<u64>,String>{
    if stop.signal!=5{return Ok(None);}
    let pc=linux::instruction_pointer(session.pid)?;
    let image=binary::read(session.path.to_str().ok_or("Target path is not valid Unicode")?)?;
    let candidates=if image.architecture.contains("x86"){vec![pc.saturating_sub(1)]}else if image.architecture.contains("aarch64")||image.architecture.contains("arm64"){vec![pc,pc.saturating_sub(4)]}else{vec![pc]};
    for address in candidates{
        let Some(bp)=session.breakpoints.get(&address)else{continue;};
        if !bp.enabled{continue;}
        let trap=bp.trap.clone();let original=bp.original.clone();
        if linux::read_memory(session.pid,address,trap.len())?!=trap{continue;}
        linux::write_memory(session.pid,address,&original)?;
        linux::set_instruction_pointer(session.pid,address)?;
        if let Some(bp)=session.breakpoints.get_mut(&address){bp.enabled=false;}
        return Ok(Some(address));
    }
    Ok(None)
}

#[cfg(target_os="linux")]
fn mark_linux_exited(session:&mut Session,stop:&linux::Stop){session.target_exited=true;session.state="closed".into();session.closed_reason=Some("process-exited".into());session.breakpoints.clear();if let Some(child)=session.child.as_mut(){let _=child.try_wait();}let _=stop;}

#[cfg(target_os="linux")]
fn detach_linux_after_timeout(session:&mut Session)->Result<String,String>{
    linux::stop_process(session.pid)?;
    let stop=linux::wait_stop(session.pid,5_000)?;
    if stop.exited{mark_linux_exited(session,&stop);return Ok(format!("process exited with status {}",stop.status));}
    if !linux::streams_match(session.pid,&session.tty){return Err("target output sinks changed; debugger remains attached".into());}
    linux::restore_all_breakpoints(session)?;
    if unsafe{linux::ptrace(linux::PTRACE_DETACH,session.pid,std::ptr::null_mut(),std::ptr::null_mut())}<0{return Err(format!("unable to detach target after stopping it: {}",std::io::Error::last_os_error()));}
    session.state="closed".into();session.closed_reason=Some("command-deadline".into());
    Ok("the target was stopped, breakpoints restored, and the debugger detached".into())
}

#[cfg(any(target_os="linux",target_os="windows"))]
fn debug_read_args(rest:&str,default:usize)->Result<(usize,u64),String>{let (count,addr)=rest.split_once('@').map(|(a,b)|(a.trim(),b.trim())).unwrap_or((rest.trim(),""));let n=count.split_whitespace().find_map(|x|x.parse::<usize>().ok()).unwrap_or(default).clamp(1,8192);let raw=if addr.is_empty(){count.split_whitespace().find(|x|x.starts_with("0x")).unwrap_or("0") }else{addr};let address=raw.strip_prefix("0x").or_else(||raw.strip_prefix("0X")).and_then(|x|u64::from_str_radix(x,16).ok()).or_else(||raw.parse().ok()).ok_or("debugger address is invalid")?;Ok((n,address))}
#[cfg(any(target_os="linux",target_os="windows"))]
fn hex_dump(address:u64,bytes:&[u8])->String{bytes.chunks(16).enumerate().map(|(i,row)|format!("0x{:016x}  {}",address+i as u64*16,row.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(" "))).collect::<Vec<_>>().join("\n")}
#[cfg(any(target_os="linux",target_os="windows"))]
fn decode_memory(bytes:&[u8],address:u64,arch:&str,bits:u8,count:usize)->String{let mut rows=Vec::new();let mut at=0;for _ in 0..count{if at>=bytes.len(){break;}if arch.contains("aarch64")||arch.contains("arm64"){if bytes.len()-at<4{break;}let i=crate::a64_decode::decode(u32::from_le_bytes(bytes[at..at+4].try_into().unwrap()),address+at as u64);rows.push(format!("0x{:x}  {}",address+at as u64,i.text));at+=4;}else{let mode=match bits{16=>crate::x86_decode::Machine::Bits16,32=>crate::x86_decode::Machine::Bits32,_=>crate::x86_decode::Machine::Bits64};match crate::x86_decode::decode(&bytes[at..],mode,address+at as u64){Ok(i)=>{rows.push(format!("0x{:x}  {}",address+at as u64,i.text));at+=i.length.max(1)},Err(_)=>{rows.push(format!("0x{:x}  .byte 0x{:02x}",address+at as u64,bytes[at]));at+=1}}}}rows.join("\n")}
#[cfg(target_os="linux")]
fn uuid()->String{static C:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);let mut bytes=[0u8;16];if let Ok(mut f)=std::fs::File::open("/dev/urandom"){use std::io::Read;let _=f.read_exact(&mut bytes);}else{let x=C.fetch_add(1,std::sync::atomic::Ordering::Relaxed);bytes[..8].copy_from_slice(&x.to_le_bytes());bytes[8..].copy_from_slice(&(std::process::id()as u64).to_le_bytes());}bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",bytes[0],bytes[1],bytes[2],bytes[3],bytes[4],bytes[5],bytes[6],bytes[7],bytes[8],bytes[9],bytes[10],bytes[11],bytes[12],bytes[13],bytes[14],bytes[15])}

#[cfg(target_os="windows")]
fn uuid()->String{
    static C:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);
    let mut bytes=[0u8;16];
    if !windows::random_bytes(&mut bytes){let counter=C.fetch_add(1,std::sync::atomic::Ordering::Relaxed);let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_nanos()).unwrap_or(0);let digest=crate::cdp_client::sha256_hex(format!("{}:{counter}:{now}",std::process::id()).as_bytes());for(i,pair)in digest.as_bytes().chunks_exact(2).take(16).enumerate(){bytes[i]=u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"),16).unwrap_or(0);}}
    bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
    format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",bytes[0],bytes[1],bytes[2],bytes[3],bytes[4],bytes[5],bytes[6],bytes[7],bytes[8],bytes[9],bytes[10],bytes[11],bytes[12],bytes[13],bytes[14],bytes[15])
}

#[cfg(target_os="windows")]
fn run_windows_debug_command(session:&mut Session,command:&str)->Result<(String,&'static str),String>{
    let (verb,rest)=split_debug_command(command);
    // The file and network statements are answered by the shared console
    // module. They run in this process and start no program.
    if crate::debug_console::is_statement(&verb){
        return Ok((crate::debug_console::terminate(crate::debug_console::run(&verb,&rest,&mut session.cwd)?),"complete"));
    }
    // The shell statement and the `!` shell escape run through the
    // first-party shell executor; no sh process starts.
    if verb.starts_with('!')||verb=="shell"{
        let arg=if let Some(after_bang)=command.trim().strip_prefix('!'){
            after_bang.trim().to_owned()
        }else{
            rest.trim().to_owned()
        };
        if arg.is_empty(){return Ok(("A shell command is required.\n".to_owned(),"complete"));}
        return Ok((crate::debug_session::engine::shell_executor::run(&arg,session.cwd.as_deref()),"complete"));
    }
    match verb.as_str(){
        "help"|"?"|"?v"=>return Ok((native_debug_command_help(),"complete")),
        "info"|"i"=>return Ok((debug_session_info(session),"complete")),
        _=>{}
    }
    let architecture=session.architecture.clone();
    let bits=session.bits;
    let Some(target)=session.windows.as_mut()else{return Err("the native Windows debugger session has no attached target".into());};
    match verb.as_str(){
        "regs"|"registers"|"dr"=>Ok((target.registers()?,"complete")),
        "pc"=>Ok((format!("0x{:x}",target.program_counter()?),"complete")),
        "px"|"memory"=>{let (count,address)=debug_arguments(&rest,64,target.program_counter()?)?;let bytes=target.read_memory(address,count)?;Ok((hex_dump(address,&bytes),"complete"))},
        "pd"|"disassemble"=>{let (count,address)=debug_arguments(&rest,16,target.program_counter()?)?;let length=count.saturating_mul(8).clamp(4,8192);let bytes=target.read_memory(address,length)?;Ok((decode_memory(&bytes,address,&architecture,bits,count),"complete"))},
        "wx"|"write-memory"=>{let (address_text,bytes_text)=split_write_arguments(&rest)?;let address=parse_debug_address(&address_text)?;let bytes=debug_hex_bytes(&bytes_text)?;target.write_memory(address,&bytes)?;Ok((format!("wrote {} bytes at 0x{address:x}",bytes.len()),"complete"))},
        "db"|"break"|"bp"=>{if rest.trim().is_empty(){return Ok((debug_breakpoint_list(target),"complete"));}let address=parse_debug_address(rest.trim())?;target.set_breakpoint(address)?;Ok((format!("breakpoint set at 0x{address:x}"),"complete"))},
        "dbd"|"delete"|"unbreak"=>{let address=parse_debug_address(rest.trim())?;target.remove_breakpoint(address)?;Ok((format!("breakpoint removed at 0x{address:x}"),"complete"))},
        "ds"|"step"|"si"=>Ok((target.step()?,"complete")),
        "dc"|"cont"|"continue"|"c"=>match target.continue_until_stop(NATIVE_CONTINUE_TIMEOUT_MS as u32)?{Some(text)=>Ok((text,"complete")),None=>Ok((format!("the target exited with status {}",target.exit_code.unwrap_or(0)),"complete"))},
        "dm"|"map"|"memory-map"=>{let (text,truncated)=target.memory_map()?;Ok((if truncated{format!("{text}... the memory map output was bounded ...")}else{text},"complete"))},
        other=>Err(format!("the native debug command set does not implement {other}")),
    }
}

/// The software breakpoints the native Windows engine has armed.
#[cfg(target_os="windows")]
fn debug_breakpoint_list(target:&windows::Target)->String{
    let addresses=target.breakpoint_addresses();
    if addresses.is_empty(){return "no software breakpoints are set".into();}
    addresses.iter().map(|address|format!("0x{address:x} enabled")).collect::<Vec<_>>().join("\n")
}

#[cfg(target_os="windows")]
mod windows{
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::path::Path;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::time::Instant;

    type Handle=usize;
    const INVALID_HANDLE:Handle=usize::MAX;
    const GENERIC_READ:u32=0x8000_0000;
    const GENERIC_WRITE:u32=0x4000_0000;
    const FILE_SHARE_READ:u32=1;
    const FILE_SHARE_WRITE:u32=2;
    const OPEN_EXISTING:u32=3;
    const FILE_ATTRIBUTE_NORMAL:u32=0x80;
    const FILE_TYPE_CHAR:u32=2;
    const STARTF_USESTDHANDLES:u32=0x100;
    const DEBUG_ONLY_THIS_PROCESS:u32=0x2;
    const DBG_CONTINUE:u32=0x0001_0002;
    const DBG_EXCEPTION_NOT_HANDLED:u32=0x8001_0001;
    const EXCEPTION_DEBUG_EVENT:u32=1;
    const CREATE_THREAD_DEBUG_EVENT:u32=2;
    const CREATE_PROCESS_DEBUG_EVENT:u32=3;
    const EXIT_PROCESS_DEBUG_EVENT:u32=5;
    const LOAD_DLL_DEBUG_EVENT:u32=6;
    const EXCEPTION_BREAKPOINT:u32=0x8000_0003;
    const EXCEPTION_SINGLE_STEP:u32=0x8000_0004;
    const THREAD_GET_CONTEXT:u32=0x0008;
    const THREAD_SET_CONTEXT:u32=0x0010;
    const PROCESS_VM_OPERATION:u32=0x0008;
    const PROCESS_VM_READ:u32=0x0010;
    const PROCESS_VM_WRITE:u32=0x0020;
    const PAGE_EXECUTE_READWRITE:u32=0x40;
    const MEM_COMMIT:u32=0x1000;
    const CONTEXT_AMD64:u32=0x0010_0000;
    const CONTEXT_ARM64:u32=0x0040_0000;
    const CONTEXT_CONTROL:u32=1;
    const CONTEXT_INTEGER:u32=2;
    const EFLAGS_TRAP:u32=0x100;
    const ARM64_CPSR_SS:u32=0x0020_0000;
    #[cfg(target_arch="aarch64")]
    const ADDRESS_LIMIT:u64=0x0000_ffff_ffff_ffff;
    #[cfg(not(target_arch="aarch64"))]
    const ADDRESS_LIMIT:u64=0x0000_7fff_ffff_ffff;
    const OUTPUT_LIMIT:usize=2*1024*1024;

    #[repr(C)]
    #[derive(Clone,Copy)]
    struct SecurityAttributes{length:u32,security_descriptor:*mut c_void,inherit_handle:i32}
    #[repr(C)]
    struct StartupInfoW{cb:u32,reserved:*mut u16,desktop:*mut u16,title:*mut u16,x:u32,y:u32,x_size:u32,y_size:u32,x_chars:u32,y_chars:u32,fill_attribute:u32,flags:u32,show_window:u16,reserved_size:u16,reserved2:*mut u8,std_input:*mut c_void,std_output:*mut c_void,std_error:*mut c_void}
    #[repr(C)]
    struct ProcessInformation{process:*mut c_void,thread:*mut c_void,process_id:u32,thread_id:u32}
    #[repr(C)]
    struct ExceptionRecord{code:u32,flags:u32,record:*mut c_void,address:*mut c_void,parameter_count:u32,parameters:[usize;15]}
    #[repr(C,align(16))]
    struct Context64{bytes:[u8;2048]}
    #[repr(C,align(8))]
    struct MemoryInfo{bytes:[u8;64]}

    #[link(name="kernel32")]
    unsafe extern "system"{
        fn CreateFileW(name:*const u16,access:u32,share:u32,security:*mut u8,creation:u32,flags:u32,template:*mut u8)->*mut u8;
        fn GetFileType(handle:*mut c_void)->u32;
        fn CreateProcessW(application:*const u16,command_line:*mut u16,process_attributes:*mut SecurityAttributes,thread_attributes:*mut SecurityAttributes,inherit_handles:i32,flags:u32,environment:*mut c_void,current_directory:*const u16,startup:*mut StartupInfoW,information:*mut ProcessInformation)->i32;
        fn WaitForDebugEvent(event:*mut c_void,milliseconds:u32)->i32;
        fn ContinueDebugEvent(process_id:u32,thread_id:u32,continue_status:u32)->i32;
        fn CloseHandle(handle:*mut c_void)->i32;
        fn OpenThread(access:u32,inherit:i32,thread_id:u32)->isize;
        fn GetThreadContext(thread:*mut c_void,context:*mut c_void)->i32;
        fn SetThreadContext(thread:*mut c_void,context:*const c_void)->i32;
        fn ReadProcessMemory(process:*mut c_void,address:*const c_void,buffer:*mut c_void,size:usize,read:*mut usize)->i32;
        fn WriteProcessMemory(process:*mut c_void,address:*mut c_void,buffer:*const c_void,size:usize,written:*mut usize)->i32;
        fn VirtualProtectEx(process:*mut c_void,address:*mut c_void,size:usize,new_protect:u32,old_protect:*mut u32)->i32;
        fn VirtualQueryEx(process:*mut c_void,address:*const c_void,information:*mut c_void,size:usize)->usize;
        fn FlushInstructionCache(process:*mut c_void,address:*const c_void,size:usize)->i32;
        fn DebugActiveProcessStop(process_id:u32)->i32;
        fn TerminateProcess(process:isize,exit_code:u32)->i32;
        fn GetLastError()->u32;
    }
    #[link(name="bcrypt")]
    unsafe extern "system"{fn BCryptGenRandom(algorithm:*mut c_void,buffer:*mut u8,length:u32,flags:u32)->i32;}

    pub fn random_bytes(bytes:&mut [u8])->bool{unsafe{BCryptGenRandom(ptr::null_mut(),bytes.as_mut_ptr(),bytes.len() as u32,2)>=0}}

    #[derive(Clone,Copy)]
    struct Pending{process_id:u32,thread_id:u32,continue_status:u32,exception_code:u32,exception_address:u64}

    pub struct Target{pub pid:u32,process:Handle,thread:Handle,pub architecture:String,pub bits:u8,pub tty_name:String,pending:Option<Pending>,current_thread:u32,breakpoints:BTreeMap<u64,Vec<u8>>,pub exited:bool,pub exit_code:Option<u32>}

    impl Target{
        pub fn launch(path:&Path,tty:&str,architecture:String,bits:u8)->Result<Self,String>{
            let mode=tty.trim().trim_end_matches(':').to_ascii_uppercase();
            if !matches!(mode.as_str(),"CON"|"CONIN$"|"CONOUT$"){return Err("inferior_tty must name the current Windows console (CON, CONIN$, or CONOUT$)".into());}
            let mut input_security=SecurityAttributes{length:std::mem::size_of::<SecurityAttributes>() as u32,security_descriptor:ptr::null_mut(),inherit_handle:1};
            let mut output_security=input_security;
            let input_name:Vec<u16>="CONIN$\0".encode_utf16().collect();
            let output_name:Vec<u16>="CONOUT$\0".encode_utf16().collect();
            let input=unsafe{CreateFileW(input_name.as_ptr(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,(&mut input_security as *mut SecurityAttributes).cast(),OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,ptr::null_mut()) as Handle};
            if input==INVALID_HANDLE{return Err(format!("Cannot open the selected console input: {}",last_error()));}
            let output=unsafe{CreateFileW(output_name.as_ptr(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,(&mut output_security as *mut SecurityAttributes).cast(),OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,ptr::null_mut()) as Handle};
            if output==INVALID_HANDLE{unsafe{CloseHandle(input as *mut c_void)};return Err(format!("Cannot open the selected console output: {}",last_error()));}
            if unsafe{GetFileType(input as *mut c_void)}!=FILE_TYPE_CHAR||unsafe{GetFileType(output as *mut c_void)}!=FILE_TYPE_CHAR{unsafe{CloseHandle(input as *mut c_void);CloseHandle(output as *mut c_void)};return Err("The selected inferior_tty is not a Windows console device.".into());}
            let mut startup:StartupInfoW=unsafe{std::mem::zeroed()};
            startup.cb=std::mem::size_of::<StartupInfoW>() as u32;
            startup.flags=STARTF_USESTDHANDLES;
            startup.std_input=input as *mut c_void;startup.std_output=output as *mut c_void;startup.std_error=output as *mut c_void;
            let app:Vec<u16>=path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let mut command_line=quote_path(path);
            let mut info:ProcessInformation=unsafe{std::mem::zeroed()};
            let created=unsafe{CreateProcessW(app.as_ptr(),command_line.as_mut_ptr(),ptr::null_mut(),ptr::null_mut(),1,DEBUG_ONLY_THIS_PROCESS,ptr::null_mut(),ptr::null(),&mut startup,&mut info)};
            unsafe{CloseHandle(input as *mut c_void);CloseHandle(output as *mut c_void)};
            if created==0{return Err(format!("Unable to start target {}: {}",path.display(),last_error()));}
            Ok(Self{pid:info.process_id,process:info.process as Handle,thread:info.thread as Handle,architecture,bits,tty_name:"CONIN$ / CONOUT$".into(),pending:None,current_thread:info.thread_id,breakpoints:BTreeMap::new(),exited:false,exit_code:None})
        }

        pub fn wait_for_stop(&mut self,timeout_ms:u32)->Result<Option<String>,String>{
            let started=Instant::now();
            loop{
                let elapsed=started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                if elapsed>=timeout_ms{return Err(format!("timeout after {timeout_ms} ms"));}
                let remaining=timeout_ms-elapsed;
                let mut storage=[0u64;32];
                let received=unsafe{WaitForDebugEvent(storage.as_mut_ptr().cast(),remaining)};
                if received==0{let code=unsafe{GetLastError()};if code==121||code==0{return Err(format!("timeout after {timeout_ms} ms"));}return Err(format!("waiting for a debug event failed: {code}"));}
                let raw=unsafe{std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(),std::mem::size_of_val(&storage))};
                let event_code=u32_at(raw,0);let process_id=u32_at(raw,4);let thread_id=u32_at(raw,8);let union=if cfg!(target_pointer_width="64"){16}else{12};
                match event_code{
                    EXCEPTION_DEBUG_EVENT=>{
                        let exception_code=u32_at(raw,union);let exception_address=ptr_at(raw,union+16) as u64;
                        self.current_thread=thread_id;
                        let disposition=if exception_code==EXCEPTION_BREAKPOINT||exception_code==EXCEPTION_SINGLE_STEP{DBG_CONTINUE}else{DBG_EXCEPTION_NOT_HANDLED};
                        self.pending=Some(Pending{process_id,thread_id,continue_status:disposition,exception_code,exception_address});
                        if exception_code==EXCEPTION_SINGLE_STEP{self.clear_trap_flag(thread_id)?;}
                        return Ok(Some(if exception_code==EXCEPTION_BREAKPOINT{format!("breakpoint at 0x{exception_address:x}")}else if exception_code==EXCEPTION_SINGLE_STEP{format!("single-step at 0x{exception_address:x}")}else{format!("exception 0x{exception_code:08x} at 0x{exception_address:x}")}));
                    }
                    EXIT_PROCESS_DEBUG_EVENT=>{
                        self.exit_code=Some(u32_at(raw,union));self.exited=true;
                        unsafe{ContinueDebugEvent(process_id,thread_id,DBG_CONTINUE);}
                        return Ok(None);
                    }
                    CREATE_THREAD_DEBUG_EVENT=>{let handle=ptr_at(raw,union);if handle!=0{unsafe{CloseHandle(handle as *mut c_void);}}}
                    CREATE_PROCESS_DEBUG_EVENT=>{for offset in [union,union+8,union+16]{let handle=ptr_at(raw,offset);if handle!=0{unsafe{CloseHandle(handle as *mut c_void);}}}}
                    LOAD_DLL_DEBUG_EVENT=>{let handle=ptr_at(raw,union);if handle!=0{unsafe{CloseHandle(handle as *mut c_void);}}}
                    _=>{}
                }
                if unsafe{ContinueDebugEvent(process_id,thread_id,DBG_CONTINUE)}==0{return Err(format!("unable to continue debug event: {}",last_error()));}
            }
        }

        fn resume_pending(&mut self)->Result<(),String>{
            if let Some(event)=self.pending.take(){if unsafe{ContinueDebugEvent(event.process_id,event.thread_id,event.continue_status)}==0{return Err(format!("unable to continue debug event: {}",last_error()));}}
            Ok(())
        }
        fn require_stopped(&self)->Result<(),String>{if self.exited{return Err("the target process has exited".into());}if self.pending.is_none(){return Err("the target is running; wait for a debug event before inspecting it".into());}Ok(())}
        fn thread_handle(&self,thread_id:u32)->Result<Handle,String>{let h=unsafe{OpenThread(THREAD_GET_CONTEXT|THREAD_SET_CONTEXT,0,thread_id)};if h==0{Err(format!("cannot open target thread {thread_id}: {}",last_error()))}else{Ok(h as Handle)}}

        fn is_arm64(&self)->bool{self.architecture.contains("aarch64")||self.architecture.contains("arm64")}
        fn context(&self,thread_id:u32)->Result<Context64,String>{
            if self.bits!=64{return Err("native 32-bit thread context is unavailable for this process architecture".into());}
            let arm64=self.is_arm64();
            if cfg!(target_arch="aarch64")&&!arm64{return Err("an x64 emulation context is not available through the native Arm64 register layout".into());}
            if cfg!(target_arch="x86_64")&&arm64{return Err("an Arm64 thread context is not available through the native x64 register layout".into());}
            if !cfg!(any(target_arch="x86_64",target_arch="aarch64")){return Err("the current Windows host context layout is not implemented for this architecture".into());}
            let thread=self.thread_handle(thread_id)?;let mut context=Context64{bytes:[0;2048]};
            let (flags_at,flags)=if arm64{(0,CONTEXT_ARM64|CONTEXT_CONTROL|CONTEXT_INTEGER)}else{(48,CONTEXT_AMD64|CONTEXT_CONTROL|CONTEXT_INTEGER)};
            context.bytes[flags_at..flags_at+4].copy_from_slice(&flags.to_ne_bytes());
            let ok=unsafe{GetThreadContext(thread as *mut c_void,context.bytes.as_mut_ptr().cast())};unsafe{CloseHandle(thread as *mut c_void)};
            if ok==0{return Err(format!("cannot read target thread context: {}",last_error()));}Ok(context)
        }
        fn set_context(&self,thread_id:u32,context:&Context64)->Result<(),String>{
            let thread=self.thread_handle(thread_id)?;let ok=unsafe{SetThreadContext(thread as *mut c_void,context.bytes.as_ptr().cast())};unsafe{CloseHandle(thread as *mut c_void)};
            if ok==0{return Err(format!("cannot write target thread context: {}",last_error()));}Ok(())
        }
        fn trap_field(&self)->(usize,u32){if self.is_arm64(){(4,ARM64_CPSR_SS)}else{(68,EFLAGS_TRAP)}}
        fn program_counter_field(&self)->usize{if self.is_arm64(){264}else{248}}
        fn clear_trap_flag(&self,thread_id:u32)->Result<(),String>{let mut context=self.context(thread_id)?;let (at,mask)=self.trap_field();let flags=u32_at(&context.bytes,at)&!mask;context.bytes[at..at+4].copy_from_slice(&flags.to_ne_bytes());self.set_context(thread_id,&context)}
        fn set_trap_flag(&self,thread_id:u32,enabled:bool)->Result<(),String>{let mut context=self.context(thread_id)?;let (at,mask)=self.trap_field();let mut flags=u32_at(&context.bytes,at);if enabled{flags|=mask}else{flags&=!mask}context.bytes[at..at+4].copy_from_slice(&flags.to_ne_bytes());self.set_context(thread_id,&context)}
        fn instruction_pointer(&self,thread_id:u32)->Result<u64,String>{Ok(u64_at(&self.context(thread_id)?.bytes,self.program_counter_field()))}
        fn set_instruction_pointer(&self,thread_id:u32,address:u64)->Result<(),String>{let mut context=self.context(thread_id)?;let at=self.program_counter_field();context.bytes[at..at+8].copy_from_slice(&address.to_ne_bytes());self.set_context(thread_id,&context)}

        pub fn registers(&self)->Result<String,String>{
            self.require_stopped()?;let context=self.context(self.current_thread)?;let b=&context.bytes;
            if self.is_arm64(){Ok(format!("pc 0x{:x}\nsp 0x{:x}\nfp 0x{:x}\nx0 0x{:x}\ncpsr 0x{:x}",u64_at(b,264),u64_at(b,256),u64_at(b,240),u64_at(b,8),u32_at(b,4)))}else{Ok(format!("rip 0x{:x}\nrsp 0x{:x}\nrbp 0x{:x}\nrax 0x{:x}\nrflags 0x{:x}",u64_at(b,248),u64_at(b,152),u64_at(b,160),u64_at(b,120),u32_at(b,68)))}
        }
        pub fn read_memory(&self,address:u64,length:usize)->Result<Vec<u8>,String>{
            self.require_stopped()?;let mut bytes=vec![0u8;length];let mut read=0usize;
            let ok=unsafe{ReadProcessMemory(self.process as *mut c_void,address as usize as *const c_void,bytes.as_mut_ptr().cast(),length,&mut read)};
            if ok==0{return Err(format!("cannot read process memory at 0x{address:x}: {}",last_error()));}
            bytes.truncate(read);if read!=length{return Err(format!("only {read} of {length} bytes were readable at 0x{address:x}"));}Ok(bytes)
        }
        /// The instruction pointer of the thread the debugger currently owns.
        pub fn program_counter(&self)->Result<u64,String>{self.instruction_pointer(self.current_thread)}
        pub fn write_memory(&self,address:u64,bytes:&[u8])->Result<(),String>{
            let mut old=0u32;let protected=unsafe{VirtualProtectEx(self.process as *mut c_void,address as usize as *mut c_void,bytes.len(),PAGE_EXECUTE_READWRITE,&mut old)};
            if protected==0{return Err(format!("cannot make target memory writable at 0x{address:x}: {}",last_error()));}
            let mut written=0usize;let ok=unsafe{WriteProcessMemory(self.process as *mut c_void,address as usize as *mut c_void,bytes.as_ptr().cast(),bytes.len(),&mut written)};
            let write_error=if ok==0||written!=bytes.len(){Some(if ok==0{last_error()}else{0})}else{None};
            let mut ignored=0u32;let restored=unsafe{VirtualProtectEx(self.process as *mut c_void,address as usize as *mut c_void,bytes.len(),old,&mut ignored)};
            if ok!=0{unsafe{FlushInstructionCache(self.process as *mut c_void,address as usize as *const c_void,bytes.len());}}
            if let Some(code)=write_error{return Err(if code==0{format!("only {written} of {} bytes were written at 0x{address:x}",bytes.len())}else{format!("cannot write target memory at 0x{address:x}: {code}")});}
            if restored==0{return Err(format!("memory was written at 0x{address:x}, but its original protection could not be restored: {}",last_error()));}Ok(())
        }
        fn breakpoint_bytes(&self)->&'static [u8]{if self.is_arm64(){&[0x00,0x00,0x20,0xd4]}else{&[0xcc]}}
        pub fn set_breakpoint(&mut self,address:u64)->Result<Vec<u8>,String>{
            self.require_stopped()?;if let Some(original)=self.breakpoints.get(&address){return Ok(original.clone());}
            let original=self.read_memory(address,self.breakpoint_bytes().len())?;self.write_memory(address,self.breakpoint_bytes())?;self.breakpoints.insert(address,original.clone());Ok(original)
        }
        pub fn breakpoint_count(&self)->usize{self.breakpoints.len()}
        /// The addresses of the software breakpoints this engine has armed.
        pub fn breakpoint_addresses(&self)->Vec<u64>{self.breakpoints.keys().copied().collect()}
        pub fn remove_breakpoint(&mut self,address:u64)->Result<(),String>{
            self.require_stopped()?;let original=self.breakpoints.get(&address).cloned().ok_or_else(||format!("no breakpoint is set at 0x{address:x}"))?;
            if self.read_memory(address,self.breakpoint_bytes().len())?!=self.breakpoint_bytes(){return Err(format!("breakpoint bytes at 0x{address:x} changed; refusing to overwrite them"));}
            self.write_memory(address,&original)?;self.breakpoints.remove(&address);Ok(())
        }
        pub fn remove_all_breakpoints(&mut self)->Result<(),String>{
            self.require_stopped()?;let entries=self.breakpoints.iter().map(|(address,bytes)|(*address,bytes.clone())).collect::<Vec<_>>();
            for(address,original)in &entries{if self.read_memory(*address,self.breakpoint_bytes().len())?!=self.breakpoint_bytes(){return Err(format!("breakpoint bytes at 0x{address:x} changed; refusing to overwrite them"));}let _=original;}
            for(address,original)in entries{self.write_memory(address,&original)?;}
            self.breakpoints.clear();Ok(())
        }
        fn execute_breakpoint_instruction(&mut self,event:Pending)->Result<String,String>{
            let address=event.exception_address;
            let Some(original)=self.breakpoints.get(&address).cloned()else{return Err("the current stop is not at a managed breakpoint".into());};
            self.write_memory(address,&original)?;self.set_instruction_pointer(event.thread_id,address)?;self.set_trap_flag(event.thread_id,true)?;
            self.pending=Some(Pending{continue_status:DBG_CONTINUE,..event});self.resume_pending()?;
            let stop=self.wait_for_stop(5_000);
            let reinsert=self.write_memory(address,self.breakpoint_bytes());
            let stop=stop?;
            reinsert?;
            Ok(stop.unwrap_or_else(||format!("process exited with status {}",self.exit_code.unwrap_or(0))))
        }
        pub fn step(&mut self)->Result<String,String>{
            self.require_stopped()?;
            if let Some(event)=self.pending{if event.exception_code==EXCEPTION_BREAKPOINT&&self.breakpoints.contains_key(&event.exception_address){return self.execute_breakpoint_instruction(event);}}
            self.set_trap_flag(self.current_thread,true)?;self.resume_pending()?;
            match self.wait_for_stop(5_000)?{Some(text)=>Ok(text),None=>Ok(format!("process exited with status {}",self.exit_code.unwrap_or(0)))}
        }
        pub fn continue_until_stop(&mut self,timeout_ms:u32)->Result<Option<String>,String>{
            if self.exited{return Ok(None);}
            if let Some(event)=self.pending{if event.exception_code==EXCEPTION_BREAKPOINT&&self.breakpoints.contains_key(&event.exception_address){let _=self.execute_breakpoint_instruction(event)?;if self.exited{return Ok(None);}}}
            self.resume_pending()?;self.wait_for_stop(timeout_ms)
        }
        pub fn memory_map(&self)->Result<(String,bool),String>{
            self.require_stopped()?;let mut output=String::from("base              end               size       state  protect  type\n");let mut address=0u64;let mut truncated=false;let mut regions=0usize;
            while address<ADDRESS_LIMIT{
                let mut info=MemoryInfo{bytes:[0;64]};let size=unsafe{VirtualQueryEx(self.process as *mut c_void,address as usize as *const c_void,info.bytes.as_mut_ptr().cast(),std::mem::size_of::<MemoryInfo>())};
                if size==0{address=address.saturating_add(0x10000);continue;}
                let base=usize_at(&info.bytes,0) as u64;let region=usize_at(&info.bytes,24) as u64;let state=u32_at(&info.bytes,32);let protect=u32_at(&info.bytes,36);let kind=u32_at(&info.bytes,40);
                if region==0{address=address.saturating_add(0x10000);continue;}
                if state==MEM_COMMIT{let end=base.saturating_add(region);output.push_str(&format!("0x{base:016x} 0x{end:016x} {region:08x}  {state:04x}   {protect:04x}    {kind:04x}\n"));regions+=1;if output.len()>=OUTPUT_LIMIT||regions>=8192{truncated=true;break;}}
                let next=base.saturating_add(region);if next<=address{break;}address=next;
            }
            if truncated{output.push_str("... memory map output was bounded; completion is unknown ...\n");}Ok((output,truncated))
        }
        pub fn detach(&mut self)->Result<(),String>{
            if self.exited{if self.process!=0{unsafe{CloseHandle(self.process as *mut c_void)};self.process=0;}if self.thread!=0{unsafe{CloseHandle(self.thread as *mut c_void)};self.thread=0;}return Ok(());}
            self.remove_all_breakpoints()?;
            self.resume_pending()?;
            if unsafe{DebugActiveProcessStop(self.pid)}==0{return Err(format!("cannot detach from process {}: {}",self.pid,last_error()));}
            if self.process!=0{unsafe{CloseHandle(self.process as *mut c_void)};self.process=0;}if self.thread!=0{unsafe{CloseHandle(self.thread as *mut c_void)};self.thread=0;}Ok(())
        }
        pub fn terminate(&mut self){
            if self.exited{return;}
            let _=self.resume_pending();
            if self.process!=0{unsafe{TerminateProcess(self.process as isize,1);}}
            let _=self.wait_for_stop(5_000);
            unsafe{DebugActiveProcessStop(self.pid);}
            if self.process!=0{unsafe{CloseHandle(self.process as *mut c_void)};self.process=0;}if self.thread!=0{unsafe{CloseHandle(self.thread as *mut c_void)};self.thread=0;}
        }
    }

    impl Drop for Target{fn drop(&mut self){if self.process!=0{unsafe{CloseHandle(self.process as *mut c_void)};}if self.thread!=0{unsafe{CloseHandle(self.thread as *mut c_void)};}}}

    fn quote_path(path:&Path)->Vec<u16>{let mut wide=Vec::with_capacity(path.as_os_str().len()+3);wide.push(b'"' as u16);wide.extend(path.as_os_str().encode_wide());wide.push(b'"' as u16);wide.push(0);wide}
    fn last_error()->u32{unsafe{GetLastError()}}
    fn u32_at(bytes:&[u8],offset:usize)->u32{u32::from_ne_bytes(bytes.get(offset..offset.saturating_add(4)).and_then(|x|x.try_into().ok()).unwrap_or([0;4]))}
    fn u64_at(bytes:&[u8],offset:usize)->u64{u64::from_ne_bytes(bytes.get(offset..offset.saturating_add(8)).and_then(|x|x.try_into().ok()).unwrap_or([0;8]))}
    fn usize_at(bytes:&[u8],offset:usize)->usize{usize::from_ne_bytes(bytes.get(offset..offset.saturating_add(std::mem::size_of::<usize>())).and_then(|x|x.try_into().ok()).unwrap_or([0;std::mem::size_of::<usize>()]))}
    fn ptr_at(bytes:&[u8],offset:usize)->usize{usize_at(bytes,offset)}
}

#[cfg(target_os="linux")]
mod linux{
    use std::ffi::c_void;use std::path::Path;use std::time::{Duration,Instant};
    pub const PTRACE_TRACEME:i32=0;pub const PTRACE_PEEKDATA:i32=2;pub const PTRACE_POKEDATA:i32=5;pub const PTRACE_CONT:i32=7;pub const PTRACE_SINGLESTEP:i32=9;pub const PTRACE_DETACH:i32=17;pub const PTRACE_GETREGSET:i32=0x4204;pub const PTRACE_SETREGSET:i32=0x4205;const NT_PRSTATUS:u32=1;
    #[repr(C)]struct Iovec{base:*mut c_void,len:usize}
    unsafe extern "C"{#[link_name="ptrace"] fn raw_ptrace(request:i32,pid:i32,addr:*mut c_void,data:*mut c_void)->isize;fn waitpid(pid:i32,status:*mut i32,options:i32)->i32;fn isatty(fd:i32)->i32;fn __errno_location()->*mut i32;fn kill(pid:i32,signal:i32)->i32;}
    pub unsafe fn ptrace(request:i32,pid:i32,addr:*mut c_void,data:*mut c_void)->isize{unsafe{raw_ptrace(request,pid,addr,data)}}
    pub fn is_terminal(fd:i32)->bool{unsafe{isatty(fd)==1}}
    pub struct Stop{pub exited:bool,pub status:i32,pub signal:i32}
    pub fn wait_stop(pid:i32,timeout_ms:u64)->Result<Stop,String>{let start=Instant::now();loop{let mut status=0;let got=unsafe{waitpid(pid,&mut status,1|0x4000_0000)};if got==pid{let stopped=status&0xff==0x7f;if stopped{return Ok(Stop{exited:false,status,signal:(status>>8)&0xff});}return Ok(Stop{exited:true,status:if status&0x7f==0{(status>>8)&0xff}else{128+(status&0x7f)},signal:0});}if got<0{let e=std::io::Error::last_os_error();if e.kind()!=std::io::ErrorKind::Interrupted{return Err(e.to_string());}}if start.elapsed()>=Duration::from_millis(timeout_ms){return Err(format!("timeout after {timeout_ms} ms"));}std::thread::sleep(Duration::from_millis(2));}}
    pub fn streams_match(pid:i32,tty:&Path)->bool{let expected=std::fs::canonicalize(tty).ok();let Some(expected)=expected else{return false};(0..=2).all(|fd|std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok().and_then(|x|std::fs::canonicalize(x).ok()).is_some_and(|x|x==expected))}
    pub fn read_memory(pid:i32,address:u64,len:usize)->Result<Vec<u8>,String>{let word_size=std::mem::size_of::<usize>();let mask=(word_size-1) as u64;let mut out=Vec::with_capacity(len);while out.len()<len{let current=address.checked_add(out.len() as u64).ok_or("debugger memory range overflows")?;let aligned=current&!mask;let word=peek_word(pid,aligned)?.to_ne_bytes();let offset=(current-aligned) as usize;let take=(word_size-offset).min(len-out.len());out.extend_from_slice(&word[offset..offset+take]);}Ok(out)}
    pub fn write_memory(pid:i32,address:u64,bytes:&[u8])->Result<(),String>{let word_size=std::mem::size_of::<usize>();let mask=(word_size-1) as u64;let mut written=0usize;while written<bytes.len(){let current=address.checked_add(written as u64).ok_or("debugger memory range overflows")?;let aligned=current&!mask;let mut word=peek_word(pid,aligned)?.to_ne_bytes();let offset=(current-aligned) as usize;let take=(word_size-offset).min(bytes.len()-written);word[offset..offset+take].copy_from_slice(&bytes[written..written+take]);let value=usize::from_ne_bytes(word);if unsafe{ptrace(PTRACE_POKEDATA,pid,aligned as usize as *mut c_void,value as *mut c_void)}<0{return Err(std::io::Error::last_os_error().to_string());}written+=take;}Ok(())}
    fn peek_word(pid:i32,address:u64)->Result<usize,String>{unsafe{*__errno_location()=0;}let result=unsafe{ptrace(PTRACE_PEEKDATA,pid,address as usize as *mut c_void,std::ptr::null_mut())};if result==-1{let error=unsafe{*__errno_location()};if error!=0{return Err(std::io::Error::from_raw_os_error(error).to_string());}}Ok(result as usize)}
    pub fn single_step(pid:i32,timeout_ms:u64)->Result<Stop,String>{if unsafe{ptrace(PTRACE_SINGLESTEP,pid,std::ptr::null_mut(),std::ptr::null_mut())}<0{return Err(std::io::Error::last_os_error().to_string());}wait_stop(pid,timeout_ms)}
    fn register_bytes(pid:i32)->Result<[u8;512],String>{let mut bytes=[0u8;512];let mut io=Iovec{base:bytes.as_mut_ptr().cast(),len:bytes.len()};if unsafe{ptrace(PTRACE_GETREGSET,pid,NT_PRSTATUS as usize as *mut c_void,(&mut io as *mut Iovec).cast())}<0{return Err(std::io::Error::last_os_error().to_string());}Ok(bytes)}
    #[cfg(target_arch="x86_64")]pub fn instruction_pointer(pid:i32)->Result<u64,String>{Ok(le64(&register_bytes(pid)?,128))}
    #[cfg(target_arch="aarch64")]pub fn instruction_pointer(pid:i32)->Result<u64,String>{Ok(le64(&register_bytes(pid)?,256))}
    #[cfg(not(any(target_arch="x86_64",target_arch="aarch64")))]pub fn instruction_pointer(_pid:i32)->Result<u64,String>{Err("the Linux register layout is not implemented for this host architecture".into())}
    #[cfg(target_arch="x86_64")]pub fn set_instruction_pointer(pid:i32,address:u64)->Result<(),String>{let mut bytes=register_bytes(pid)?;bytes[128..136].copy_from_slice(&address.to_ne_bytes());write_register_bytes(pid,&mut bytes)}
    #[cfg(target_arch="aarch64")]pub fn set_instruction_pointer(pid:i32,address:u64)->Result<(),String>{let mut bytes=register_bytes(pid)?;bytes[256..264].copy_from_slice(&address.to_ne_bytes());write_register_bytes(pid,&mut bytes)}
    #[cfg(not(any(target_arch="x86_64",target_arch="aarch64")))]pub fn set_instruction_pointer(_pid:i32,_address:u64)->Result<(),String>{Err("the Linux register layout is not implemented for this host architecture".into())}
    fn write_register_bytes(pid:i32,bytes:&mut [u8;512])->Result<(),String>{
        #[cfg(target_arch="x86_64")]let size=216;
        #[cfg(target_arch="aarch64")]let size=272;
        #[cfg(not(any(target_arch="x86_64",target_arch="aarch64")))]let size=bytes.len();
        let mut io=Iovec{base:bytes.as_mut_ptr().cast(),len:size};if unsafe{ptrace(PTRACE_SETREGSET,pid,NT_PRSTATUS as usize as *mut c_void,(&mut io as *mut Iovec).cast())}<0{return Err(std::io::Error::last_os_error().to_string());}Ok(())
    }
    pub fn registers(pid:i32)->Result<String,String>{let bytes=register_bytes(pid)?;
        #[cfg(target_arch="x86_64")]return Ok(format!("rip 0x{:x}\nrsp 0x{:x}\nrbp 0x{:x}\nrax 0x{:x}",le64(&bytes,128),le64(&bytes,152),le64(&bytes,32),le64(&bytes,80)));
        #[cfg(target_arch="aarch64")]return Ok(format!("pc 0x{:x}\nsp 0x{:x}\nx29 0x{:x}\nx0 0x{:x}",le64(&bytes,256),le64(&bytes,248),le64(&bytes,232),le64(&bytes,0)));
        #[cfg(not(any(target_arch="x86_64",target_arch="aarch64")))]Err("the Linux register layout is not implemented for this host architecture".into())
    }
    pub fn restore_all_breakpoints(session:&mut super::Session)->Result<(),String>{
        let entries=session.breakpoints.iter().map(|(address,bp)|(*address,bp.original.clone(),bp.trap.clone(),bp.enabled)).collect::<Vec<_>>();
        for(address,original,trap,enabled)in &entries{if *enabled&&read_memory(session.pid,*address,trap.len())?!=*trap{return Err(format!("breakpoint bytes at 0x{address:x} changed; refusing to overwrite them"));}let _=original;}
        for(address,original,trap,enabled)in entries{if enabled{write_memory(session.pid,address,&original)?;}let _=trap;}
        session.breakpoints.clear();
        Ok(())
    }
    pub fn stop_process(pid:i32)->Result<(),String>{if unsafe{kill(pid,19)}<0{return Err(std::io::Error::last_os_error().to_string());}Ok(())}
    fn le64(b:&[u8],at:usize)->u64{u64::from_ne_bytes(b[at..at+8].try_into().unwrap_or([0;8]))}
}
#[cfg(target_os="linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os="linux")]
use std::os::unix::fs::FileTypeExt;
#[cfg(target_os="linux")]
fn is_terminal(fd:i32)->bool{linux::is_terminal(fd)}
