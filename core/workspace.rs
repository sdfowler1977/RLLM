//! Workspace navigation, source access and app-owned project directories.
//! Device storage is the native filesystem on every platform. Internal `phone_*`
//! identifiers stay so saved access state still loads.
use super::*;
const SECTIONS:&[&str]=&["cloud_selected","workspace_projects","workspace_storage","workspace_setup","workspace_permissions","workspace_defaults","workspace_new","workspace_locations","phone_locations","network_locations","document_providers","workspace_programs","workspace_research","workspace_snapshots","workspace_files"];
fn provider_controls()->bool{cfg!(target_os="android")}
pub(super) fn retired_provider_route(action:&str)->bool{
 let bytes=action.as_bytes();
 bytes.len()==12&&bytes[6]==b'_'&&bytes[7..]==*b"drive"&&bytes[..6].iter().all(|b|b.is_ascii_lowercase())
}
fn legacy_route(name:&str)->&str{
 if retired_provider_route(name){if provider_controls(){"document_providers"}else{"workspace_storage"}}
 else if !provider_controls()&&matches!(name,"document_providers"|"cloud_selected"){"workspace_storage"}
 else if !provider_controls()&&name=="cloud_setup"{"workspace_setup"}
 else{name}
}
fn require_provider()->Result<()>{if provider_controls(){Ok(())}else{Err("Document providers are not available on this host".into())}}
fn migrate_saved_routes(st:&mut Json){
 let dialog=text(st,"dialog");let migrated=legacy_route(&dialog);
 if migrated!=dialog{put(st,"dialog",s(migrated));}
 let items=match get(st,"workspace_stack"){Arr(items)=>items.as_slice(),_=>&[][..]};
 let start=items.len().saturating_sub(12);
 let mut changed=start>0;
 let next:Vec<Json>=items[start..].iter().map(|item|{if let Str(name)=item{let migrated=legacy_route(name);if migrated!=name.as_str(){changed=true;return s(migrated);}}item.clone()}).collect();
 if changed{put(st,"workspace_stack",Arr(next));}
}
const SAVED_STATE_LIMIT:usize=6*1024*1024-4096;
const EVENT_INPUT_LIMIT:usize=8*1024*1024;
const PROVIDER_TEXT_CAP:usize=1024*1024;
const PLATFORM_SAVE_LIMIT:usize=6*1024*1024;
const PLATFORM_EVENT_SLACK:usize=32*1024;
const JSON_ESCAPE_MAX:usize=6;
const PROVIDER_REASON_LIMIT:usize=180;
fn provider_request(st:&Json,root:&str,content:&str)->Json{
 let mut inputs=obj(vec![
  ("ticket",s("")),
  ("cloud_response",obj(vec![("content",s(content))])),
  ("phone_access_granted",Bool(true)),
  ("gateway_status",s("")),
  ("device",obj(vec![
   ("memory_bytes",Num("0".into())),("heap_bytes",Num("0".into())),("cores",Num("1".into())),
   ("abi",s(&"a".repeat(64))),
   ("application_id",s(&"a".repeat(256))),
   ("microphone_granted",Bool(false)),("all_files_access",Bool(false)),
   ("device_root_status",s(&"a".repeat(64))),
   ("device_root_enabled",Bool(false)),
  ])),
 ]);
 let draft=text(st,"draft");if !draft.is_empty(){put(&mut inputs,"draft",s(&draft));}
 obj(vec![("op",s("event")),("defer_policy_commit",Bool(true)),("action",s("cloud_text_result")),("state",st.clone()),("inputs",inputs),("root",s(root))])
}
fn provider_event_base(st:&Json,root:&str)->usize{provider_request(st,root,"").string().len().saturating_add(PLATFORM_EVENT_SLACK)}
fn provider_text_growth(content:&str)->usize{quote(content).len().saturating_sub(2)}
fn provider_text_limit(st:&Json,root:&str)->usize{
 let room=EVENT_INPUT_LIMIT.saturating_sub(provider_event_base(st,root));
 (room/JSON_ESCAPE_MAX).min(PROVIDER_TEXT_CAP)
}
fn provider_text_fits(st:&Json,root:&str,content:&str)->bool{
 provider_event_base(st,root).saturating_add(provider_text_growth(content))<=EVENT_INPUT_LIMIT
}
fn cloud_read_effect(doc:&Json,ticket:&str,limit:usize)->Json{
 obj(vec![
  ("kind",s("cloud_read")),("uri",get(doc,"uri").clone()),("mime",get(doc,"mime").clone()),("ticket",s(ticket)),
  ("limit",Num(limit.to_string())),("reason_limit",Num(PROVIDER_REASON_LIMIT.to_string())),
 ])
}
fn bounded_provider_reason(reason:&str)->String{
 let mut out=String::new();
 for c in reason.chars(){if c.is_control(){continue;}let extra=c.len_utf8();if out.len().saturating_add(extra)>PROVIDER_REASON_LIMIT{break;}out.push(c);}
 if out.is_empty(){"Document provider read failed".into()}else{out}
}
fn persisted_bytes(value:&Json)->usize{value.string().len().max(super::mcp_schema::state_bytes(value))}
fn encoded_len(value:&str)->usize{
 let mut n=0usize;
 for c in value.chars(){
  let cost=match c{'"'|'\\'|'/'|'\n'|'\r'|'\t'|'\u{8}'|'\u{c}'=>2,c if c<' '=>6,c=>c.len_utf8()};
  n=n.saturating_add(cost);
 }
 n
}
fn failure_state(st:&Json,notice:&str)->Json{
 let mut candidate=st.clone();
 put(&mut candidate,"notice",s(notice));
 put(&mut candidate,"notice_error",Bool(true));
 candidate
}
fn fit_provider_notice(st:&Json,reason:&str)->String{
 let full=bounded_provider_reason(reason);
 let base_bytes=persisted_bytes(&failure_state(st,""));
 let fits=|notice:&str,slack:usize| base_bytes.saturating_add(encoded_len(notice)).saturating_add(slack)<=PLATFORM_SAVE_LIMIT;
 let marker=" [shortened to fit the save limit]";
 for slack in [256usize,64,0]{
  if fits(&full,slack){return full;}
  let chars:Vec<char>=full.chars().collect();
  let mut best:Option<String>=None;
  let mut lo=0usize;
  let mut hi=chars.len();
  while lo<hi{
   let mid=lo+(hi-lo+1)/2;
   let mut trial:String=chars.iter().take(mid).collect();
   if mid<chars.len(){trial.push_str(marker);}
   if fits(&trial,slack){best=Some(trial);lo=mid;}
   else if mid==0{break;}
   else{hi=mid-1;}
  }
  if let Some(notice)=best{return notice;}
  if fits("Document provider read failed",slack){return "Document provider read failed".into();}
  if fits("",slack){return String::new();}
 }
 String::new()
}
fn provider_stopped(st:&mut Json,reason:&str)->Result<Json>{
 let notice=fit_provider_notice(st,reason);
 *st=failure_state(st,&notice);
 Err(notice)
}
fn callback_text<'a>(value:&'a Json,key:&str)->Option<&'a str>{match get(value,key){Str(text)=>Some(text.as_str()),_=>None}}
pub(super) fn rows()->Vec<Json>{vec![button("Projects","workspace_projects"),button("Storage","workspace_storage"),button("Tools and servers","mcp_client_menu"),button("Investigation","workspace_research"),button("Programs","workspace_programs"),button("Setup","workspace_setup")]}
pub(super) fn set_access(st:&mut Json,provider:&str,value:bool){let mut access=get(st,"storage_access").clone();if access==Null{access=obj(vec![]);}put(&mut access,provider,Bool(value));put(st,"storage_access",access);}
pub(super) fn allowed(st:&Json,provider:&str)->bool{
 match get(get(st,"storage_access"),provider){
  Bool(false)=>false,
  Str(value)=>!matches!(value.to_ascii_lowercase().as_str(),"false"|"0"|"off"|"no"),
  _=>true,
 }
}
fn access_flag(value:&Json)->Option<bool>{
 match value{
  Bool(flag)=>Some(*flag),
  Str(text)=>match text.to_ascii_lowercase().as_str(){"true"|"1"|"on"|"yes"=>Some(true),"false"|"0"|"off"|"no"=>Some(false),_=>None},
  _=>None,
 }
}
fn access_choice(inputs:&Json,key:&str,error:&str)->Result<bool>{access_flag(get(inputs,key)).ok_or_else(||error.to_string())}
pub(super) fn check_tool(st:&Json,tool:&str)->Result<()>{
 let provider=if tool.starts_with("phone_"){"phone"}else if tool.starts_with("drive_"){"network"}else if tool=="mcp"{"mcp"}else{return Ok(())};
 if !allowed(st,provider){return Err(format!("{} access is off in Workspace → Setup → Access permissions",match provider{"phone"=>"Device storage","network"=>"Network storage",_=>"MCP server"}));}Ok(())
}
pub(super) fn source_for_purpose(st:&Json,purpose:&str)->&'static str{
 if purpose.starts_with("mcp_client_"){return "mcp";}
 if purpose.starts_with("project_transfer:"){return if boolean(get(st,"project_transfer"),"phone"){"phone"}else{"network"};}
 if purpose.starts_with("drive")||purpose.starts_with("remote_")||purpose.starts_with("storage_")||["saved","saved_verify","saved_probe","project_saved","project_file","file","listing"].contains(&purpose){return "network";}
 ""
}
pub(super) fn check_effect(st:&Json,e:&Json)->Result<()>{
 let kind=text(e,"kind");if kind=="tool"{return check_tool(st,&text(e,"tool"));}
 let provider=if kind=="network"{source_for_purpose(st,&text(e,"purpose"))}else if ["phone_revision","project_phone"].contains(&kind.as_str()){ "phone" }else if kind=="project_payload"{if boolean(get(e,"record"),"phone"){"phone"}else{"network"}}else{""};
 if !provider.is_empty()&&!allowed(st,provider){return check_tool(st,if provider=="phone"{"phone_read"}else if provider=="mcp"{"mcp"}else{"drive_read"});}Ok(())
}
pub(super) fn denied_callback(st:&Json,action:&str,inputs:&Json)->Option<Json>{
 if !["network_result","tool_result","phone_revision_result","project_phone_result"].contains(&action){return None;}
 let source=source_for_purpose(st,&text(inputs,"purpose"));let tool=text(get(st,"operation_expected"),"tool");
 let source=if !source.is_empty(){source}else if tool.starts_with("phone_")||action=="phone_revision_result"{"phone"}else if tool.starts_with("drive_"){ "network" }else{""};
 if source.is_empty()||allowed(st,source){return None;}let mut next=inputs.clone();if let Obj(fields)=&mut next{fields.remove("data");fields.remove("output");}put(&mut next,"error",s("Source access was turned off; the operation result was withheld"));Some(next)
}
fn title(st:&Json)->String{let id=text(st,"workspace_selected");let listed=match get(st,"workspaces"){Arr(items)=>items.as_slice(),_=>&[][..]};listed.iter().take(32).find(|v|text(v,"id")==id).map(|v|text(v,"name")).unwrap_or_else(||"Workspace".into())}
fn popup(title:&str,fields:Vec<Json>,buttons:Vec<Json>)->Json{let mut value=modal(title,fields,buttons);put(&mut value,"close_label",s("Back"));value}
fn setting(st:&Json,key:&str)->String{if let Bool(value)=get(get(st,"edit"),key){if *value{"true".into()}else{"false".into()}}else{allowed(st,key).to_string()}}
pub(super) fn modal_for(st:&Json)->Option<Json>{
 let name=legacy_route(&text(st,"dialog")).to_string();Some(match name.as_str(){
 "workspace_projects"=>popup("Projects",vec![field_ui("current","Current workspace",&title(st),"readonly")],vec![button("New workspace","workspace_new"),button("Switch workspace","workspace_locations"),button("Choose work tree","phone_folder"),button("Project files","workspace_files"),button("Project snapshots","workspace_snapshots")]),
 "workspace_files"=>popup("Project files",vec![],vec![button("Browse files","files"),button("New or edited text file","editor"),button("Read text","reader"),button("Search files","search")]),
 "workspace_storage"=>{let mut buttons=vec![button("Device storage","phone_locations"),button("Network locations","network_locations")];if provider_controls(){buttons.push(button("Document providers","document_providers"));}popup("Storage",vec![],buttons)},
 "phone_locations"=>{let access=crate::host_fs::process_access();let mut buttons=vec![button("Choose device folder","phone_folder"),button("Browse device files","phone_files"),button("Read device text","phone_reader"),button("New device file","phone_editor"),button("Device text revision","phone_update_editor"),button("Last revision","phone_revision_status"),button("Attach selected file to chat","phone_file")];if access.contains("Windows consent prompt"){buttons.insert(0,button("Request administrator access","device_elevation"));}popup("Device storage",vec![field_ui("location","Selected folder",&text(st,"phone_uri"),"readonly"),field_ui("privilege","Device access",&access,"readonly")],buttons)},
 "network_locations"=>popup("Network locations",vec![field_ui("location","Network folder",&endpoint_summary(&text(get(st,"drive"),"url")),"readonly"),field_ui("forms","Address forms","WebDAV URL, \\\\server\\share, mapped drive Z:\\folder, or smb://server/share.","readonly")],vec![button("Browse network files","drive_list"),button("Read network text","drive_reader"),button("New network file","drive_editor"),button("Network text revision","drive_update_editor"),button("New network folder","drive_folder"),button("Copy text to workspace","drive_copy")]),
 "document_providers"=>popup("Document providers",vec![field_ui("account","File access","Choose an installed document provider or a local file in the device file locations. Provider accounts are managed by the selected app.","readonly"),field_ui("shares","Network shares","A provider folder is separate from SMB. SMB shares use smb://server/share in Network locations.","readonly")],vec![button("Browse provider documents","cloud_browse")]),
 "workspace_setup"=>{let mut buttons=vec![button(if cfg!(windows){"Device storage"}else{"Device storage and scope"},"phone_access"),button("Network drive connection","drive_edit")];if provider_controls(){buttons.push(button("Document provider access","cloud_setup"));}buttons.extend([button("MCP connections","mcp_client_connections"),button("Edit active MCP connection","mcp_client_settings"),button("Access permissions","workspace_permissions"),button("Default saves","workspace_defaults")]);popup("Setup",vec![],buttons)},
 "workspace_permissions"=>{let mut fields=vec![field_ui("phone","Device storage access",&setting(st,"phone"),"check"),field_ui("network","Network storage access",&setting(st,"network"),"check")];if provider_controls(){fields.push(field_ui("cloud","Document provider access",&setting(st,"cloud"),"check"));}fields.push(field_ui("mcp","MCP server access",&setting(st,"mcp"),"check"));popup("Access permissions",fields,vec![button("Apply permissions","workspace_access_save")])},
 "workspace_defaults"=>popup("Default saves",vec![field_ui("phone_default","Use selected device folder",if boolean(get(st,"drive"),"phone_default"){"true"}else{"false"},"check"),field_ui("autosave","Save completed replies",if boolean(get(st,"drive"),"autosave"){"true"}else{"false"},"check")],vec![button("Apply default saves","workspace_defaults_save")]),
 "workspace_new"=>popup("New workspace",vec![field_ui("name","Workspace name",&text(get(st,"edit"),"name"),"text")],vec![button("Create workspace","workspace_create")]),
 "workspace_locations"=>{let mut buttons=vec![button("Original workspace","workspace_select:default")];let listed=match get(st,"workspaces"){Arr(items)=>items.as_slice(),_=>&[][..]};for v in listed.iter().take(32){buttons.push(button(&text(v,"name"),&format!("workspace_select:{}",text(v,"id"))));}let fields=if listed.len()>32{vec![field_ui("coverage","Workspace list","partial: workspace list stopped at 32 locations","readonly")]}else{vec![]};popup("Workspaces",fields,buttons)},
 "workspace_snapshots"=>popup("Project snapshots",vec![field_ui("archive_path","Project archive path",&text(get(st,"edit"),"archive_path"),"text")],vec![button("Export project ZIP","project_export"),button("Import project ZIP","project_import"),button("Save project to default storage","project_save"),button("Save project to network storage","project_save_drive"),button("Save a project file","artifact")]),
 "workspace_programs"=>popup("Programs",vec![],vec![button("Shell program check","script_check"),button("Shell program execution","script_run")]),
 "workspace_research"=>popup("Investigation",vec![],vec![button("Question and design process","inquiry"),button("File investigation","investigation"),button("Web search","web_search"),button("Observations","investigation_records"),button("Traffic map & WAF","traffic_map_view"),button("Hypotheses","investigation_claims"),button("Experiments","investigation_experiments"),button("Reconstruction","reconstruction_new")]),
 "cloud_setup"=>popup("Document provider access",vec![field_ui("access","Allow document provider access",if allowed(st,"cloud"){"true"}else{"false"},"check"),field_ui("accounts","Accounts","Use the selected provider's account setup or the device account settings. No particular provider is required.","readonly")],vec![button("Apply access","workspace_source_access:cloud"),button("Add a provider account","cloud_sign_in"),button("Access permissions","workspace_permissions"),button("Remove selected document grants","cloud_disconnect")]),
 "cloud_selected"=>{if !allowed(st,"cloud"){return Some(popup("Document providers",vec![field_ui("access","Source access","Off","readonly")],vec![button("Access permissions","workspace_permissions")]));}let doc=get(st,"cloud_document");let mut buttons=vec![button("Open selected file","cloud_open"),button("Read selected text","cloud_read")];if get(doc,"content")!=&Null{buttons.push(button("Copy text to workspace","cloud_copy"));}popup("Provider document",vec![field_ui("name","File",&text(doc,"name"),"readonly"),field_ui("mime","Type",&text(doc,"mime").replace("\r","").replace("\n",""),"readonly"),field_ui("preview","Text",&text(doc,"content"),"readonly")],buttons)},
 _=>return None,
 })
}
pub(super) fn remember(st:&mut Json,action:&str){
 migrate_saved_routes(st);
 if ["workspace","chat","history","config","settings","navigation","agent_settings","link_home"].contains(&action){put(st,"workspace_stack",Arr(vec![]));return;}
 let navigation=SECTIONS.contains(&action)||action.starts_with("mcp_tool:")||["cloud_setup","cloud_browse","cloud_read","mcp_client_menu","mcp_tools","mcp_streams","mcp_client_connections","mcp_client_new","mcp_client_settings","mcp_client_call","mcp_client_review","phone_access","drive_edit","phone_files","phone_reader","phone_editor","phone_update_editor","phone_revision_status","drive_list","drive_reader","drive_editor","drive_update_editor","drive_folder","drive_copy","files","editor","reader","search","investigation","web_search","script_check","script_run","project_export","project_import","project_save","project_save_drive","artifact","inquiry","investigation_records","traffic_map_view","investigation_claims","investigation_experiments","reconstruction_new"].contains(&action);
 if !navigation{return;}let current=text(st,"dialog");if current.is_empty(){put(st,"workspace_stack",Arr(vec![]));return;}
 if !SECTIONS.contains(&current.as_str())&&!["cloud_setup","mcp_client_menu","mcp_client_connections","mcp_tools","mcp_streams","mcp_client_call","storage_settings"].contains(&current.as_str()){return;}if current==action{return;}
 let mut stack=array(st,"workspace_stack");if stack.len()<12&&stack.last()!=Some(&s(&current)){stack.push(s(&current));put(st,"workspace_stack",Arr(stack));}
}

pub(super) fn back(st:&mut Json)->bool{
 let current=text(st,"dialog");if current=="mcp_client_review"{put(st,"mcp_client_pending",Null);}
 let items=match get(st,"workspace_stack"){Arr(items)=>items.as_slice(),_=>&[][..]};
 let start=items.len().saturating_sub(12);
 let mut stack=items[start..].to_vec();
 if let Some(previous)=stack.pop(){put(st,"workspace_stack",Arr(stack));put(st,"dialog",previous);return true;}
 if SECTIONS.contains(&current.as_str())||current=="cloud_setup"{put(st,"dialog",Null);return true;}false
}
pub(super) fn handles(action:&str)->bool{retired_provider_route(action)||SECTIONS.contains(&action)||["workspace_access_save","workspace_defaults_save","workspace_create","drive_save","cloud_setup","cloud_browse","cloud_sign_in","cloud_result","cloud_text_result","cloud_release_result","cloud_read","cloud_open","cloud_copy","cloud_disconnect","cloud_cancel","cloud_failure","project_import","archive_accept","archive_reject"].contains(&action)||action.starts_with("workspace_source_access:")||action.starts_with("workspace_select:")}
fn plain_directory_name(name:&str)->bool{
 if name.is_empty()||directory_name_too_long(name)||name.chars().any(|c|c.is_control()||c=='/'||c=='\\'){return false;}
 let mut parts=std::path::Path::new(name).components();
 match parts.next(){Some(std::path::Component::Normal(part)) if parts.next().is_none()=>part==std::ffi::OsStr::new(name),_=>false}
}
#[cfg(windows)]
fn directory_name_too_long(name:&str)->bool{name.encode_utf16().count()>255}
#[cfg(not(windows))]
fn directory_name_too_long(name:&str)->bool{name.len()>255}
fn ordinary_directory(info:&std::fs::Metadata)->bool{
 if !info.is_dir()||info.file_type().is_symlink(){return false;}
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;if info.file_attributes()&0x400!=0{return false;}}
 true
}
fn ordinary_file(info:&std::fs::Metadata)->bool{
 if !info.is_file()||info.file_type().is_symlink(){return false;}
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;if info.file_attributes()&0x400!=0{return false;}}
 true
}
fn root_for(st:&Json,root:&str,id:&str)->Result<PathBuf>{
 let current=Path::new(root).canonicalize().map_err(|e|e.to_string())?;let parent=current.parent().ok_or("Workspace parent unavailable")?;
 let base=if text(st,"workspace_selected").is_empty(){current.file_name().ok_or("Workspace name unavailable")?.to_string_lossy().into_owned()}else{text(st,"workspace_original")};
 let leaf=if id.is_empty(){base}else{format!("workspace-{id}")};
 if !plain_directory_name(&leaf){return Err("Original workspace location changed".into());}
 let target=parent.join(&leaf);if target.parent()!=Some(parent){return Err("Original workspace location changed".into());}
 Ok(target)
}
fn select(st:&mut Json,root:&str,id:&str)->Result<()>{
 if interaction::locked(st)||get(st,"pending")!=&Null||get(st,"mcp_client_pending")!=&Null||get(st,"project_transfer")!=&Null{return Err("Finish the current operation before switching workspaces".into());}
 let target=root_for(st,root,id)?;let info=fs::symlink_metadata(&target).map_err(|e|e.to_string())?;if !ordinary_directory(&info){return Err("Choose an existing app workspace directory".into());}
 let resolved=fs::canonicalize(&target).map_err(|e|e.to_string())?;let anchor=Path::new(root).canonicalize().map_err(|e|e.to_string())?;let anchor_parent=anchor.parent().ok_or("Workspace parent unavailable")?;
 if resolved.parent()!=Some(anchor_parent){return Err("Original workspace location changed".into());}
 if text(st,"workspace_selected").is_empty(){let name=anchor.file_name().ok_or("Workspace name unavailable")?.to_string_lossy().into_owned();if !plain_directory_name(&name){return Err("Original workspace location changed".into());}put(st,"workspace_original",s(&name));}
 put(st,"workspace_selected",s(id));approval_rules::namespace(st,&resolved.to_string_lossy());harness_rules::identity_refresh(st);put(st,"dialog",s("workspace_projects"));put(st,"page",s("workspace"));put(st,"workspace_stack",Arr(vec![]));put(st,"cloud_expected",Null);inquiry::forget(st);Ok(())
}
fn cloud_owner(st:&mut Json,phase:&str)->String{let ticket=now();let owner=obj(vec![("ticket",s(&ticket)),("phase",s(phase)),("root",get(st,"approval_root").clone()),("identity",get(st,"approval_root_identity").clone())]);put(st,"cloud_expected",owner);ticket}
fn document_uri(uri:&str)->bool{let Some(rest)=uri.strip_prefix("content://")else{return false};let Some((authority,path))=rest.split_once('/')else{return false};!authority.is_empty()&&!path.is_empty()&&uri.len()<=8192&&authority.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))&&!uri.chars().any(char::is_control)&&!uri.contains('#')}
const GRANT_CAP:usize=64;
fn document_grants(st:&Json)->Vec<Json>{
 let mut grants=Vec::new();
 let saved=match get(st,"cloud_grants"){Arr(items)=>items.as_slice(),_=>&[][..]};
 let current=get(get(st,"cloud_document"),"uri");
 for uri in saved{
  if grants.len()>=GRANT_CAP{break;}
  let Str(value)=uri else{continue};
  if document_uri(value)&&grants.iter().all(|kept|kept!=uri){grants.push(uri.clone());}
 }
 if let Str(value)=current{if document_uri(value)&&grants.iter().all(|kept|kept!=current){
  if grants.len()>=GRANT_CAP{grants.pop();}
  grants.push(current.clone());
 }}
 grants
}
fn host_archive_chooser()->bool{cfg!(windows)||cfg!(target_os="android")}
static PENDING_ARCHIVE:std::sync::Mutex<Option<Vec<u8>>>=std::sync::Mutex::new(None);
fn pending_archive()->std::sync::MutexGuard<'static,Option<Vec<u8>>>{PENDING_ARCHIVE.lock().unwrap_or_else(|poisoned|poisoned.into_inner())}
fn clear_pending_archive(){*pending_archive()=None;}
fn take_pending_archive()->Option<Vec<u8>>{pending_archive().take()}
fn keep_pending_archive(bytes:Vec<u8>){*pending_archive()=Some(bytes);}
fn base64_len(len:u64)->Option<u64>{len.checked_add(2).map(|n|n/3).and_then(|n|n.checked_mul(4))}
/// Largest raw project archive whose encoding and decoded copy both fit the
/// same memory budget project saves use, and the snapshot file cap.
fn archive_fits(raw:u64)->bool{
 let budget=crate::archive::project_budget();
 if raw>budget.min(256*1024*1024){return false;}
 let Some(encoded)=base64_len(raw) else {return false;};
 let Some(zip_cap)=encoded.checked_add(3).map(|n|n/4*3) else {return false;};
 match (raw.checked_add(encoded),encoded.checked_add(zip_cap)){
  (Some(encode_peak),Some(preview_peak))=>encode_peak<=budget&&preview_peak<=budget,
  _=>false,
 }
}
fn archive_byte_limit()->u64{
 let mut lo=0u64;
 let mut hi=crate::archive::project_budget().min(256*1024*1024);
 while lo<hi{
  let mid=lo+(hi-lo)/2+1;
  if archive_fits(mid){lo=mid;}else if mid==0{break;}else{hi=mid-1;}
 }
 lo
}
fn open_archive_file(path:&str)->Result<std::fs::File>{
 let mut options=std::fs::OpenOptions::new();
 options.read(true);
 #[cfg(windows)]
 {use std::os::windows::fs::OpenOptionsExt;let _=options.custom_flags(0x0020_0000);}
 #[cfg(any(target_os="linux",target_os="android"))]
 {use std::os::unix::fs::OpenOptionsExt;
  #[cfg(any(target_arch="aarch64",target_arch="arm",target_arch="powerpc",target_arch="powerpc64"))]
  {let _=options.custom_flags(0x8000);}
  #[cfg(not(any(target_arch="aarch64",target_arch="arm",target_arch="powerpc",target_arch="powerpc64")))]
  {let _=options.custom_flags(0x20000);}
 }
 #[cfg(any(target_os="macos",target_os="ios",target_os="tvos",target_os="watchos",target_os="visionos"))]
 {use std::os::unix::fs::OpenOptionsExt;let _=options.custom_flags(0x100);}
 options.open(path).map_err(|e|format!("The project archive could not be opened: {e}"))
}
fn read_archive_file(path:&str)->Result<Vec<u8>>{
 if path.is_empty()||path.len()>4096||path.chars().any(char::is_control){return Err("Enter a project archive path".into());}
 let listed=fs::symlink_metadata(path).map_err(|e|format!("The project archive could not be opened: {e}"))?;
 if !ordinary_file(&listed){return Err("Select a project archive file".into());}
 let mut file=open_archive_file(path)?;
 let info=file.metadata().map_err(|e|format!("The project archive could not be opened: {e}"))?;
 if !ordinary_file(&info)||info.len()!=listed.len(){return Err("Select a project archive file".into());}
 let limit=archive_byte_limit();
 if info.len()>limit{return Err("Project archive exceeds the memory budget".into());}
 let size=usize::try_from(info.len()).map_err(|_| "Project archive exceeds addressable memory".to_string())?;
 let mut bytes=Vec::new();
 bytes.try_reserve_exact(size).map_err(|_| "Project archive exceeds the memory budget".to_string())?;
 let mut offset=0usize;
 let mut scratch=[0u8;65536];
 while offset<size{
  if crate::execution::cancelled(){return Err("Project import cancelled before completion".into());}
  let want=size-offset;
  let take=want.min(scratch.len());
  let n=file.read(&mut scratch[..take]).map_err(|e|format!("The project archive could not be read: {e}"))?;
  if n==0{return Err("Project archive changed while reading".into());}
  let end=offset.checked_add(n).ok_or("Project archive offset overflow")?;
  bytes.extend_from_slice(&scratch[..n]);
  offset=end;
 }
 let mut extra=[0u8;1];
 if file.read(&mut extra).map_err(|e|format!("The project archive could not be read: {e}"))?!=0||bytes.len()!=size{
  return Err("Project archive changed while reading".into());
 }
 Ok(bytes)
}
fn encode_archive(bytes:&[u8])->Result<String>{
 let raw=u64::try_from(bytes.len()).map_err(|_| "Project archive exceeds the memory budget")?;
 if !archive_fits(raw){return Err("Project archive exceeds the memory budget".into());}
 let chars=usize::try_from(base64_len(raw).ok_or("Project archive exceeds the memory budget")?).map_err(|_| "Project archive exceeds the memory budget")?;
 let mut encoded=String::new();
 encoded.try_reserve_exact(chars).map_err(|_| "Project archive exceeds the memory budget".to_string())?;
 let table=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
 for chunk in bytes.chunks(3){
  let n=((chunk[0] as u32)<<16)|((chunk.get(1).copied().unwrap_or(0) as u32)<<8)|(chunk.get(2).copied().unwrap_or(0) as u32);
  for i in 0..4{
   if i>chunk.len(){encoded.push('=');}else{encoded.push(table[((n>>(18-6*i))&63) as usize] as char);}
  }
 }
 if encoded.len()!=chars{return Err("Project archive encoding length mismatch".into());}
 Ok(encoded)
}
fn stage_archive_review(st:&mut Json,bytes:Vec<u8>)->Result<Json>{
 let encoded=encode_archive(&bytes)?;
 drop(bytes);
 let previewed=crate::archive::preview(&obj(vec![("archive",s(&encoded))]))?;
 let raw=crate::network::unbase64(&encoded)?;
 drop(encoded);
 let mut candidate=st.clone();
 put(&mut candidate,"busy",Bool(false));
 put(&mut candidate,"archive_names",get(&previewed,"names").clone());
 put(&mut candidate,"archive_bytes",get(&previewed,"bytes").clone());
 put(&mut candidate,"dialog",s("archive_review"));
 put(&mut candidate,"notice",s("Review the project filenames before creating files"));
 put(&mut candidate,"notice_error",Bool(false));
 if persisted_bytes(&candidate)>SAVED_STATE_LIMIT.min(PLATFORM_SAVE_LIMIT){return Err("Project archive listing does not fit saved state".into());}
 keep_pending_archive(raw);
 *st=candidate;
 Ok(Null)
}
fn import_project(st:&mut Json,inputs:&Json)->Result<Json>{
 let path=text(inputs,"archive_path").trim().to_string();
 clear_pending_archive();
 if path.is_empty(){
  if !host_archive_chooser(){return Err("Enter a project archive path".into());}
  put(st,"busy",Bool(true));
  put(st,"notice",s("Select a project archive for review"));
  return Ok(obj(vec![("kind",s("document_zip"))]));
 }
 let bytes=read_archive_file(&path)?;
 stage_archive_review(st,bytes)
}
pub(super) fn cloud_callback(action:&str)->bool{matches!(action,"cloud_result"|"cloud_text_result"|"cloud_release_result"|"cloud_cancel"|"cloud_failure")}
pub(super) fn cloud_response(inputs:&Json)->&Json{if get(inputs,"cloud_response")==&Null{inputs}else{get(inputs,"cloud_response")}}
pub(super) fn cloud_expected(st:&Json,action:&str,inputs:&Json)->bool{
 let owner=get(st,"cloud_expected");let phase=text(owner,"phase");!text(owner,"ticket").is_empty()&&text(owner,"ticket")==text(inputs,"ticket")&&get(owner,"root")==get(st,"approval_root")&&get(owner,"identity")==get(st,"approval_root_identity")&&matches!(phase.as_str(),"select"|"read"|"release")&&match action{"cloud_result"=>phase=="select","cloud_text_result"=>phase=="read","cloud_release_result"=>phase=="release","cloud_cancel"|"cloud_failure"=>true,_=>false}
}
fn native_share_form(address:&str)->bool{
 let lower=address.to_ascii_lowercase();
 let bytes=address.as_bytes();
 lower.starts_with("smb://")||address.starts_with("\\\\")||address.starts_with("//")||(bytes.len()>=2&&bytes[0].is_ascii_alphabetic()&&bytes[1]==b':'&&(bytes.len()==2||bytes[2]==b'\\'||bytes[2]==b'/'))
}
fn save_drive(st:&mut Json,inputs:&Json)->Result<Json>{
 let address=text(inputs,"url").trim().to_string();
 let phone_default=if get(inputs,"phone_default")==&Null{boolean(get(st,"drive"),"phone_default")}else{boolean(inputs,"phone_default")};
 if phone_default&&text(st,"phone_uri").is_empty(){return Err("Grant a device folder before selecting it as default storage".into());}
 if address.len()>2048||(address.is_empty()&&!phone_default){return Err("Enter a WebDAV address, \\\\server\\share, a mapped drive such as Z:\\folder, or smb://server/share. A granted device folder can be the default instead.".into());}
 let mut drive=get(st,"drive").clone();
 if drive==Null{drive=obj(vec![]);}
 if native_share_form(&address){
  crate::network::url(&address,true)?;
  let tls_name=if get(inputs,"tls_name")!=&Null{text(inputs,"tls_name")}else{text(&drive,"tls_name")};
  if !tls_name.trim().is_empty(){return Err("A certificate hostname applies to HTTPS WebDAV. Clear it before saving a Windows share, mapped drive, or SMB address.".into());}
  let smb=address.to_ascii_lowercase().starts_with("smb://");
  if smb{
   let key=if get(inputs,"key")!=&Null{text(inputs,"key")}else{text(&drive,"key")};
   if !key.is_empty(){return Err("An access key is for WebDAV. Clear it and use the username and password for an SMB address.".into());}
   let user=if get(inputs,"user")!=&Null{text(inputs,"user")}else{text(&drive,"user")};
   let password=if get(inputs,"password")!=&Null{text(inputs,"password")}else{text(&drive,"password")};
   if user.trim().is_empty()||password.is_empty(){return Err("SMB share needs a username and password".into());}
  }
  for key in ["user","password","phone_default","autosave"]{if get(inputs,key)!=&Null{put(&mut drive,key,get(inputs,key).clone());}}
  if smb{put(&mut drive,"key",s(""));put(&mut drive,"auth_header",s(""));put(&mut drive,"auth_prefix",s(""));}
  else{for key in ["key","auth_header","auth_prefix"]{if get(inputs,key)!=&Null{put(&mut drive,key,get(inputs,key).clone());}}}
  put(&mut drive,"plain",Bool(true));
  put(&mut drive,"tls_name",s(""));
  put(&mut drive,"oauth_enabled",Bool(false));
  put(&mut drive,"url",s(&address));
  let mut manual=drive.clone();
  put(&mut manual,"oauth_enabled",Bool(false));
  crate::network::storage_authorization(&manual)?;
 }else{
  let address=if address.is_empty(){String::new()}else if address.contains("://"){address}else{format!("{}://{}",if boolean(inputs,"plain"){"http"}else{"https"},address)};
  if !address.is_empty(){let mut probe=crate::network::wire(&address,boolean(inputs,"plain"),"GET","",vec![])?;crate::network::tls_identity(&mut probe,&text(inputs,"tls_name"))?;}
  for key in ["tls_name","user","password","key","auth_header","auth_prefix","plain","phone_default","autosave"]{if get(inputs,key)!=&Null{put(&mut drive,key,get(inputs,key).clone());}}
  put(&mut drive,"url",s(&address));
  let mut manual=drive.clone();
  put(&mut manual,"oauth_enabled",Bool(false));
  crate::network::storage_authorization(&manual)?;
 }
 if get(inputs,"access")!=&Null{set_access(st,"network",boolean(inputs,"access"));}
 put(st,"drive",drive);
 if !back(st){put(st,"dialog",Null);}
 put(st,"notice",s("Network storage settings saved"));
 Ok(Null)
}
pub(super) fn event(st:&mut Json,action:&str,inputs:&Json,root:&str)->Result<Json>{
 migrate_saved_routes(st);
 if action=="cloud_release_result"{if !cloud_expected(st,action,inputs){return Ok(Null);}let response=cloud_response(inputs);let mut retained=document_grants(st);if let Arr(released)=get(response,"released"){for item in released{if retained.is_empty(){break;}if let Some(pos)=retained.iter().position(|uri|uri==item){retained.remove(pos);}}}let failed=!retained.is_empty();let notice=if failed{"Some selected document grants could not be released; use Remove selected document grants to retry. Access remains off."}else{"Selected document grants removed; unrelated folder grants retained"};let mut candidate=st.clone();put(&mut candidate,"cloud_grants",Arr(retained));put(&mut candidate,"cloud_expected",Null);put(&mut candidate,"notice",s(notice));put(&mut candidate,"notice_error",Bool(failed));if persisted_bytes(&candidate)>SAVED_STATE_LIMIT.min(PLATFORM_SAVE_LIMIT){put(st,"cloud_expected",Null);return provider_stopped(st,"Document grant update does not fit saved state; the previous grant list is unchanged");}*st=candidate;return Ok(Null);}
 if let Some(provider)=action.strip_prefix("workspace_source_access:"){if !["phone","cloud","network"].contains(&provider){return Err("Choose a storage source".into());}let required=match provider{"phone"=>"phone_access","cloud"=>"cloud_setup",_=>"network_locations"};if text(st,"dialog")!=required{return Err("Open the source setup first".into());}let value=access_choice(inputs,"access","Choose the source access toggle")?;set_access(st,provider,value);return Ok(obj(vec![("kind",s("storage_policy"))]));}
 if SECTIONS.contains(&action)||action=="cloud_setup"||retired_provider_route(action){put(st,"edit",obj(vec![]));put(st,"dialog",s(legacy_route(action)));return Ok(Null);}
 match action{
 "drive_save"=>return save_drive(st,inputs),
 "workspace_access_save"=>{if text(st,"dialog")!="workspace_permissions"{return Err("Open source access permissions first".into());}let mut access=obj(vec![]);let mut keys=vec!["phone","network","mcp"];if provider_controls(){keys.insert(2,"cloud");}for key in keys{let value=access_choice(inputs,key,"Choose each source access toggle")?;put(&mut access,key,Bool(value));}if !provider_controls(){let cloud=get(get(st,"storage_access"),"cloud");if cloud!=&Null{if let Some(flag)=access_flag(cloud){put(&mut access,"cloud",Bool(flag));}else{put(&mut access,"cloud",cloud.clone());}}}put(st,"storage_access",access);put(st,"notice",s("Source access permissions applied; connection settings retained"));return Ok(obj(vec![("kind",s("storage_policy"))]));},
 "workspace_defaults_save"=>{if text(st,"dialog")!="workspace_defaults"{return Err("Open Default saves first".into());}let phone=boolean(inputs,"phone_default");if phone&&text(st,"phone_uri").is_empty(){return Err("Select a device folder in Setup first".into());}if !phone{drive_root(st)?;}let mut drive=get(st,"drive").clone();if drive==Null{drive=obj(vec![]);}put(&mut drive,"phone_default",Bool(phone));put(&mut drive,"autosave",Bool(boolean(inputs,"autosave")));put(st,"drive",drive);put(st,"notice",s("Default saves applied"));},
 "workspace_create"=>{
 if text(st,"dialog")!="workspace_new"||interaction::locked(st)||get(st,"pending")!=&Null||get(st,"mcp_client_pending")!=&Null||get(st,"project_transfer")!=&Null{return Err("Open New workspace after the current operation finishes".into());}let name=text(inputs,"name").trim().to_string();if name.is_empty()||name.len()>128||name.chars().any(char::is_control){return Err("Enter a workspace name of1–128 UTF-8 bytes".into());}let existing=match get(st,"workspaces"){Arr(items)=>items.as_slice(),_=>&[]};if existing.len()>=32{return Err("The workspace list holds32 locations".into());}let mut list=existing.to_vec();
 let id=format!("{}-{}",now(),list.len());let target=root_for(st,root,&id)?;list.push(obj(vec![("id",s(&id)),("name",s(&name))]));let mut candidate=st.clone();put(&mut candidate,"workspaces",Arr(list.clone()));if persisted_bytes(&candidate)>6*1024*1024-8192{return Err("Workspace settings exceed the current saved-state allowance".into());}fs::create_dir(&target).map_err(|e|e.to_string())?;put(st,"workspaces",Arr(list));select(st,root,&id)?;put(st,"notice",s(&format!("Workspace {name} created")));},
 "cloud_sign_in"=>{require_provider()?;return Ok(obj(vec![("kind",s("cloud_account"))]));},
 "cloud_browse"=>{require_provider()?;if !allowed(st,"cloud"){put(st,"edit",obj(vec![]));put(st,"dialog",s("workspace_permissions"));return Ok(Null);}if text(get(st,"cloud_expected"),"phase")=="read"{return Err("Finish or cancel the selected document read first".into());}if document_grants(st).len()>=GRANT_CAP{return Err("Remove selected document grants before adding more documents".into());}let ticket=cloud_owner(st,"select");return Ok(obj(vec![("kind",s("cloud_document")),("ticket",s(&ticket))]));},
 "cloud_open"|"cloud_read"=>{require_provider()?;if !allowed(st,"cloud"){return Err("Document provider access is off in Setup".into());}let doc=get(st,"cloud_document").clone();if !document_uri(&text(&doc,"uri")){return Err("Select a provider document first".into());}if action=="cloud_open"{return Ok(obj(vec![("kind",s("cloud_open")),("uri",get(&doc,"uri").clone()),("mime",get(&doc,"mime").clone())]));}if interaction::locked(st)||get(st,"cloud_expected")!=&Null{return Err("Finish or cancel the current operation before reading the selected document".into());}let limit=provider_text_limit(st,root);if limit==0{return Err("Selected text does not fit the current event input limit".into());}let ticket=cloud_owner(st,"read");let mut owner=get(st,"cloud_expected").clone();put(&mut owner,"limit",Num(limit.to_string()));put(&mut owner,"reason_limit",Num(PROVIDER_REASON_LIMIT.to_string()));put(st,"cloud_expected",owner);put(st,"busy",Bool(true));return Ok(cloud_read_effect(&doc,&ticket,limit));},
 "cloud_copy"=>{require_provider()?;if !allowed(st,"cloud"){return Err("Document provider access is off in Setup".into());}let doc=get(st,"cloud_document");let Str(content)=get(doc,"content")else{return Err("Read the selected text first".into());};let name=text(doc,"name");let name=if name.is_empty()||name.contains('/')||name.contains('\\')||name==".."{"selected.txt"}else{&name};let edit=obj(vec![("path",s(name)),("content",s(content))]);let mut candidate=st.clone();put(&mut candidate,"edit",edit);put(&mut candidate,"dialog",s("editor"));if persisted_bytes(&candidate)>SAVED_STATE_LIMIT.min(PLATFORM_SAVE_LIMIT){return Err("Selected text does not fit saved state".into());}*st=candidate;},
 "cloud_disconnect"=>{require_provider()?;let grants=document_grants(st);if text(get(st,"cloud_expected"),"phase")=="read"{put(st,"busy",Bool(false));}put(st,"cloud_document",Null);put(st,"cloud_grants",Arr(grants.clone()));let ticket=cloud_owner(st,"release");let mut access=get(st,"storage_access").clone();if access==Null{access=obj(vec![]);}put(&mut access,"cloud",Bool(false));put(st,"storage_access",access);return Ok(obj(vec![("kind",s("cloud_release")),("uris",Arr(grants)),("ticket",s(&ticket))]));},
 "cloud_result"|"cloud_text_result"|"cloud_cancel"|"cloud_failure"=>{
 if !cloud_expected(st,action,inputs){return Ok(Null);}let phase=text(get(st,"cloud_expected"),"phase");let published_limit=match get(get(st,"cloud_expected"),"limit"){Num(n)=>n.parse::<usize>().ok(),_=>None};put(st,"cloud_expected",Null);if phase=="read"{put(st,"busy",Bool(false));}if !allowed(st,"cloud"){put(st,"notice",s("Document provider access is off"));return Ok(Null);}
 let response=cloud_response(inputs);
 if action=="cloud_result"{let Some(uri)=callback_text(response,"uri")else{return provider_stopped(st,"Invalid selected document metadata");};let Some(name)=callback_text(response,"name")else{return provider_stopped(st,"Invalid selected document metadata");};let Some(mime)=callback_text(response,"mime")else{return provider_stopped(st,"Invalid selected document metadata");};let uri=uri.to_string();let name=name.to_string();let mime=mime.to_string();if !document_uri(&uri)||name.len()>512||mime.len()>256||mime.chars().any(char::is_control)||name.chars().any(char::is_control){return provider_stopped(st,"Invalid selected document metadata");}let mut grants=document_grants(st);if !grants.contains(&s(&uri)){if grants.len()>=GRANT_CAP{return provider_stopped(st,"Selected document grant allowance is full");}grants.push(s(&uri));}let mut candidate=st.clone();put(&mut candidate,"cloud_grants",Arr(grants));put(&mut candidate,"cloud_document",obj(vec![("uri",s(&uri)),("name",s(&name)),("mime",s(&mime))]));put(&mut candidate,"dialog",s("cloud_selected"));put(&mut candidate,"notice",s("Provider document selected"));put(&mut candidate,"notice_error",Bool(false));if persisted_bytes(&candidate)>SAVED_STATE_LIMIT.min(PLATFORM_SAVE_LIMIT){return provider_stopped(st,"Selected document does not fit saved state; the previous document is unchanged");}*st=candidate;}
 else if action=="cloud_text_result"{let Str(content)=get(response,"content") else {return provider_stopped(st,"Provider text was not supplied");};if content.len()>PROVIDER_TEXT_CAP{return provider_stopped(st,"Selected text exceeds1MiB");}if published_limit.is_some_and(|limit|content.len()>limit){return provider_stopped(st,"Selected text exceeds the published read limit");}if !provider_text_fits(st,root,content){return provider_stopped(st,"Selected text exceeds the current event input limit");}let mut doc=get(st,"cloud_document").clone();put(&mut doc,"content",s(content));let mut candidate=st.clone();put(&mut candidate,"cloud_document",doc);put(&mut candidate,"dialog",s("cloud_selected"));put(&mut candidate,"busy",Bool(false));put(&mut candidate,"notice",s("Selected provider text opened"));put(&mut candidate,"notice_error",Bool(false));if persisted_bytes(&candidate)>SAVED_STATE_LIMIT.min(PLATFORM_SAVE_LIMIT){put(st,"busy",Bool(false));return provider_stopped(st,"Selected text does not fit saved state; the previous document is unchanged");}*st=candidate;}else if action=="cloud_failure"{let reason=match get(response,"error"){Str(value) if !value.is_empty()=>value.as_str(),_=>"Document provider read failed"};return provider_stopped(st,reason);}},
 "project_import"=>return import_project(st,inputs),
 "archive_accept"=>{
  if text(st,"dialog")!="archive_review"{return Err("No project import awaiting approval".into());}
  if let Some(bytes)=take_pending_archive(){
   let encoded=match encode_archive(&bytes){Ok(encoded)=>encoded,Err(error)=>{keep_pending_archive(bytes);return Err(error);}};
   drop(bytes);
   match crate::archive::import(&obj(vec![("archive",s(&encoded)),("root",s(root))])){
    Ok(report)=>{
     drop(encoded);
     put(st,"dialog",Null);put(st,"busy",Bool(false));put(st,"active_import",Bool(false));
     put(st,"archive_names",Null);put(st,"archive_bytes",Null);
     put(st,"notice",s(&format!("Created {} project files and {} folders",number(&report,"files"),number(&report,"directories"))));
     put(st,"notice_error",Bool(false));
     return Ok(Null);
    }
    Err(error)=>{
     if let Ok(raw)=crate::network::unbase64(&encoded){keep_pending_archive(raw);}
     put(st,"busy",Bool(false));put(st,"active_import",Bool(false));
     return Err(error);
    }
   }
  }
  put(st,"dialog",Null);put(st,"busy",Bool(true));put(st,"active_import",Bool(true));
  return Ok(obj(vec![("kind",s("archive_import"))]));
 },
 "archive_reject"=>{
  clear_pending_archive();put(st,"busy",Bool(false));put(st,"dialog",Null);put(st,"archive_names",Null);
  put(st,"notice",s("Project import cancelled"));return Ok(obj(vec![("kind",s("archive_clear"))]));
 },
 _=>{if let Some(id)=action.strip_prefix("workspace_select:"){let id=if id=="default"{""}else{id};if !id.is_empty(){let listed=match get(st,"workspaces"){Arr(items)=>items.as_slice(),_=>&[]};if listed.len()>32{return Err("The workspace list holds32 locations".into());}if !listed.iter().any(|v|text(v,"id")==id){return Err("Workspace location unavailable".into());}}select(st,root,id)?;}}
 }Ok(if action=="workspace_create"||action.starts_with("workspace_source_access:")||action.starts_with("workspace_select:"){obj(vec![("kind",s("workspace_selected"))])}else{Null})
}
