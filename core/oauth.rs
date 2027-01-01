//! Optional public-client authorization; credentials remain bound to one connection.
use super::*;
use std::collections::BTreeMap;
use std::{io::{Read,Write},sync::{Mutex,OnceLock},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
#[path="device_authorization.rs"] mod device_authorization;

#[derive(Clone,Copy,PartialEq,Eq)]
enum Target{Model(usize),Storage}
impl Target{
 fn kind(self)->&'static str{if self==Self::Storage{"storage"}else{"model"}}
 fn pending_index(self)->Json{match self{Self::Model(index)=>Num(index.to_string()),Self::Storage=>Null}}
 fn recover(pending:&Json)->Result<Self>{match get(pending,"target"){Null=>Ok(Self::Model(number(pending,"index"))),Str(value)if value=="model"=>Ok(Self::Model(number(pending,"index"))),Str(value)if value=="storage"=>Ok(Self::Storage),_=>Err("Pending authorization owner is invalid".into())}}
 fn model(self)->Result<usize>{match self{Self::Model(index)=>Ok(index),Self::Storage=>Err("Storage authorization cannot resume a model request".into())}}
}
struct Flow{target:Target,binding:String,csrf:String,verifier:String,redirect:String,phase:String,refresh:bool,model:Option<bool>,context:String,dialog:Json,created:Instant,device:Option<device_authorization::Device>,request:String,loopback:bool}
static FLOWS:OnceLock<Mutex<BTreeMap<String,Flow>>>=OnceLock::new();
static RENEWALS:OnceLock<Mutex<BTreeMap<String,(String,Instant)>>>=OnceLock::new();
static LOOPBACK:OnceLock<Mutex<BTreeMap<String,String>>>=OnceLock::new();
static LISTENERS:OnceLock<Mutex<BTreeMap<String,u16>>>=OnceLock::new();
const LEGACY_GROK_CLIENT:&str="b1a00492-073a-47ea-816f-4c329264a828";
// Shipping builds have no Grok preset until xAI issues a client for RLLM.
pub(crate) fn grok_client() -> Option<&'static str> {
    option_env!("RLLM_XAI_OAUTH_CLIENT_ID").map(str::trim)
        .filter(|id| !id.is_empty() && *id != LEGACY_GROK_CLIENT)
}
pub(crate) fn is_grok(p:&Json)->bool{text(get(p,"oauth"),"client_id")==LEGACY_GROK_CLIENT||text(get(p,"oauth"),"provider")=="xai"}
fn flows()->&'static Mutex<BTreeMap<String,Flow>>{FLOWS.get_or_init(||Mutex::new(BTreeMap::new()))}
fn loopback_returns()->&'static Mutex<BTreeMap<String,String>>{LOOPBACK.get_or_init(||Mutex::new(BTreeMap::new()))}
fn listeners()->&'static Mutex<BTreeMap<String,u16>>{LISTENERS.get_or_init(||Mutex::new(BTreeMap::new()))}
fn epoch()->Result<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|"System clock is before the supported epoch".into())}
fn secret()->Result<String>{let bytes=crate::state_crypto::random_bytes(32).map_err(|_| "Secure authorization randomness is unavailable".to_string())?;Ok(network::b64(&bytes).trim_end_matches('=').replace('+',"-").replace('/',"_"))}
fn challenge(verifier:&str)->Result<String>{let hex=harness_rules::sha256(verifier.as_bytes());let bytes=(0..hex.len()).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).map_err(|_|"Authorization digest failed".to_string())).collect::<Result<Vec<_>>>()?;Ok(network::b64(&bytes).trim_end_matches('=').replace('+',"-").replace('/',"_"))}
fn binding(p:&Json)->String{harness_rules::digest(&obj(vec![("config",get(p,"oauth").clone()),("endpoint",get(p,"endpoint").clone()),("protocol",get(p,"protocol").clone())]))}
fn token_hash(tokens:&Json)->String{let mut t=tokens.clone();if let Obj(m)=&mut t{m.remove("refresh_uncertain");}harness_rules::digest(&t)}
fn token_context(tokens:&Json)->String{let hash=token_hash(tokens);RENEWALS.get_or_init(||Mutex::new(BTreeMap::new())).lock().ok().and_then(|m|m.get(&hash).filter(|(_,t)|t.elapsed()<Duration::from_secs(3600)).map(|(v,_)|v.clone())).unwrap_or(hash)}
fn profile_context(p:&Json)->Json{let mut p=p.clone();if get(&p,"oauth_tokens")!=&Null{let context=token_context(get(&p,"oauth_tokens"));put(&mut p,"oauth_tokens",s(&context));}p}
pub(super) fn profiles_context(st:&Json)->Json{Arr(array(st,"profiles").iter().map(profile_context).collect())}
fn renewal(before:&Json,after:&Json){let origin=token_context(before);if let Ok(mut m)=RENEWALS.get_or_init(||Mutex::new(BTreeMap::new())).lock(){m.retain(|_,(_,t)|t.elapsed()<Duration::from_secs(3600));while m.len()>=128{let Some(key)=m.iter().max_by_key(|(_,(_,t))|t.elapsed()).map(|(k,_)|k.clone())else{break};m.remove(&key);}m.insert(token_hash(after),(origin,Instant::now()));}}
fn model_context(st:&Json)->String{harness_rules::digest(&obj(vec![("chat",chat(st)),("task",get(st,"task_run").clone()),("stack",get(st,"delegation_stack").clone()),("tool",get(st,"active_tool").clone()),("profiles",profiles_context(st)),("routing",get(st,"routing").clone()),("rules",harness_rules::binding(st)),("root",get(st,"approval_root_identity").clone()),("hosted",get(st,"hosted_request").clone())]))}
fn refresh_state(st:&mut Json,target:Target,uncertain:bool)->Result<()>{let mut p=current(st,target)?;let mut t=get(&p,"oauth_tokens").clone();put(&mut t,"refresh_uncertain",Bool(uncertain));put(&mut p,"oauth_tokens",t);save_current(st,target,p)}
fn renew_hosted(st:&mut Json,index:usize,before:&Json,after:&Json){let mut held=get(st,"hosted_request").clone();if held!=Null&&number(&held,"index")==index&&profile_context(get(&held,"profile"))==profile_context(before){put(&mut held,"profile",after.clone());put(st,"hosted_request",held);}}
/// The registered custom-scheme return, where the platform owns one. A host
/// that registered no scheme has no scheme to return to, so its authorization
/// return is the program's own loopback listener instead of a refused sign-in.
fn scheme_return(st:&Json)->Option<String>{let package=text(get(st,"device"),"application_id");if matches!(package.as_str(),"com.local.client"|"com.local.client.lab"){Some(format!("{package}.oauth:/callback"))}else{None}}
fn redirect_hint(st:&Json)->String{scheme_return(st).unwrap_or_else(||"http://127.0.0.1/callback (this program listens on a free local port when sign-in starts; register this loopback redirect)".into())}
fn decode(value:&str)->Result<String>{let bytes=value.as_bytes();let mut out=vec![];let mut i=0;while i<bytes.len(){match bytes[i]{b'%'=>{if i+2>=bytes.len(){return Err("Invalid authorization URI escape".into());}let hex=std::str::from_utf8(&bytes[i+1..i+3]).map_err(|_|"Invalid authorization URI escape")?;out.push(u8::from_str_radix(hex,16).map_err(|_|"Invalid authorization URI escape")?);i+=3;},b'+'=>{out.push(b' ');i+=1;},v=>{out.push(v);i+=1;}}}String::from_utf8(out).map_err(|_|"Authorization URI must be UTF-8".into())}
fn query(value:&str)->Result<BTreeMap<String,String>>{let mut out=BTreeMap::new();if value.len()>16384{return Err("Authorization URI exceeds its bound".into());}for item in value.split('&').filter(|s|!s.is_empty()){let(k,v)=item.split_once('=').unwrap_or((item,""));let key=decode(k)?;let val=decode(v)?;if key.chars().chain(val.chars()).any(char::is_control)||out.insert(key,val).is_some(){return Err("Duplicate or invalid authorization parameter".into());}}Ok(out)}
fn configuration(cfg:&Json)->Result<()>{
 if !matches!(cfg,Obj(_))||cfg.string().len()>16384{return Err("Configure authorization and token endpoints first".into());}
 if text(cfg,"authorization_endpoint").is_empty()&&text(cfg,"device_endpoint").is_empty(){return Err("Configure a browser or device authorization endpoint".into());}
 for key in ["authorization_endpoint","device_endpoint","token_endpoint"]{let url=text(cfg,key);if url.is_empty()&&key!="token_endpoint"{continue;}if url.is_empty()||url.len()>2048{return Err("Authorization endpoints require complete bounded URLs".into());}let parsed=network::url(&url,boolean(cfg,"plain"))?;let existing=query(parsed.path.split_once('?').map(|(_,q)|q).unwrap_or(""))?;if existing.keys().any(|k|["response_type","client_id","redirect_uri","scope","state","code_challenge","code_challenge_method","grant_type","code","code_verifier","refresh_token","device_code"].contains(&k.as_str())){return Err("Endpoint URLs cannot override authorization protocol parameters".into());}}
 let client=text(cfg,"client_id");if client.is_empty()||client.len()>1024||client.chars().any(char::is_control){return Err("Enter a registered public client identifier".into());}for key in ["scope","issuer"]{let v=text(cfg,key);if v.len()>2048||v.chars().any(char::is_control){return Err("Authorization scope or issuer is invalid".into());}}Ok(())
}
fn unchanged(st:&Json,input:&Json,cfg:&Json)->Result<()>{
 for key in ["authorization_endpoint","device_endpoint","token_endpoint","client_id","scope","issuer"]{let v=if get(input,key)!=&Null{get(input,key)}else{get(get(st,"form_inputs"),key)};if v!=&Null&&v.text()?!=text(cfg,key){return Err("Save changed authorization settings before signing in or refreshing".into());}}
 let plain=if get(input,"plain")!=&Null{get(input,"plain")}else{get(get(st,"form_inputs"),"plain")};if plain!=&Null&&plain!=&Bool(boolean(cfg,"plain")){return Err("Save changed authorization settings before signing in or refreshing".into());}Ok(())
}
fn bearer(token:&str)->bool{network::bearer_token(token)}
// A malformed rotation response must never be mistaken for an omitted token.
// Omission retains the existing refresh credential; a supplied value is opaque.
fn refresh_credential(response:&Json)->Result<String>{
 let value=match get(response,"refresh_token"){Null=>return Ok(String::new()),Str(value)=>value,_=>return Err("Authorization server returned a non-text refresh credential; existing credentials were retained".into())};
 if value.len()>8192||value.chars().any(char::is_control){return Err("Authorization server returned an invalid refresh credential; existing credentials were retained".into());}
 Ok(value.clone())
}
pub(crate) fn validate_profile(p:&Json)->Result<()>{configuration(get(p,"oauth"))}
pub(crate) fn authorization(p:&Json)->Result<Option<(String,String)>>{
 validate_profile(p)?;let tokens=get(p,"oauth_tokens");if text(tokens,"binding")!=binding(p){return Err("Authorization settings or model destination changed; sign in again".into());}let token=text(tokens,"access_token");if token.len()>8192||!bearer(&token){return Err("Sign in through connection authorization first".into());}if boolean(tokens,"refresh_uncertain"){return Err("The previous authorization refresh outcome is unconfirmed; sign in again before another model request".into());}let expiry=number(tokens,"expires_at")as u64;if expiry>0&&epoch()?.saturating_add(15)>=expiry{return Err("Authorization has expired; refresh or sign in from LLM connections".into());}Ok(Some(("Authorization".into(),format!("Bearer {token}"))))
}
pub(super) fn model_refresh(st:&mut Json,index:usize,hosted:bool)->Result<Option<Json>>{
 let p=current(st,Target::Model(index))?;if !boolean(&p,"oauth_enabled"){return Ok(None);}validate_profile(&p)?;let tokens=get(&p,"oauth_tokens");if text(tokens,"binding")!=binding(&p){return Ok(None);}let expiry=number(tokens,"expires_at")as u64;if expiry==0||epoch()?.saturating_add(30)<expiry||text(tokens,"refresh_token").is_empty()||boolean(tokens,"refresh_uncertain"){return Ok(None);}
 let ticket=secret()?;let context=model_context(st);let mut held=flows().lock().map_err(|_|"Authorization is unavailable")?;held.retain(|_,f|f.created.elapsed()<Duration::from_secs(600));if held.len()>=4{return Err("Authorization sessions are occupied".into());}held.insert(ticket.clone(),Flow{target:Target::Model(index),binding:flow_binding(st,Target::Model(index),&p),csrf:String::new(),verifier:String::new(),redirect:String::new(),phase:"token".into(),refresh:true,model:Some(hosted),context,dialog:get(st,"dialog").clone(),created:Instant::now(),device:None,request:String::new(),loopback:false});drop(held);
 let effect=token_request(st,&ticket,get(&p,"oauth"),vec![("grant_type","refresh_token".into()),("refresh_token",text(tokens,"refresh_token")),("client_id",text(get(&p,"oauth"),"client_id"))])?;put(st,"notice",s("Refreshing authorization before the model request"));Ok(Some(effect))
}
fn current(st:&Json,target:Target)->Result<Json>{match target{Target::Model(index)=>array(st,"profiles").get(index).cloned().ok_or("Connection no longer exists".into()),Target::Storage=>{let p=get(st,"drive").clone();network::url(&text(&p,"url"),boolean(&p,"plain"))?;Ok(p)}}}
fn save_current(st:&mut Json,target:Target,p:Json)->Result<()>{match target{Target::Model(index)=>{let mut list=array(st,"profiles");let entry=list.get_mut(index).ok_or("Connection no longer exists")?;*entry=p;put(st,"profiles",Arr(list));},Target::Storage=>put(st,"drive",p)}Ok(())}
fn connection_binding(target:Target,p:&Json)->String{if target==Target::Storage{harness_rules::digest(&network::storage_oauth_context(p))}else{binding(p)}}
fn select_target(st:&mut Json,target:Target){put(st,"oauth_target",s(target.kind()));}
// A response belongs to the credential generation that initiated it, even when
// a newer grant uses the same destination. The in-flight uncertainty flag is
// deliberately excluded by token_hash; it is not a new credential generation.
fn flow_binding(st:&Json,target:Target,p:&Json)->String{harness_rules::digest(&obj(vec![("connection",s(&connection_binding(target,p))),("credentials",s(&token_hash(get(p,"oauth_tokens")))),("root",get(st,"approval_root_identity").clone())]))}
fn selected(st:&Json)->Result<Target>{if text(st,"oauth_target")=="storage"{Ok(Target::Storage)}else{harness::route(st,"primary").map(Target::Model)}}
fn connection_fields(st:&Json)->Vec<Json>{let target=selected(st).ok();let p=target.and_then(|owner|current(st,owner).ok()).unwrap_or(Null);let storage=target==Some(Target::Storage);vec![field_ui("authorization_owner","Credential use",if storage{"This network storage connection only; model credentials remain separate"}else{"This model connection only; storage credentials remain separate"},"readonly"),field_ui("authorization_destination","Authorized destination",&endpoint_summary(&text(&p,if storage{"url"}else{"endpoint"})),"readonly")]}
fn owner(st:&Json)->String{text(get(st,"oauth_expected"),"ticket")}
// oauth_return reaches event only after expected() accepts this predicate.
// Loopback finish is a normal action, so the predicate has to be applied again
// before a code exchange or an error parameter can cancel the grant.
fn return_state(flow:&Flow,q:&BTreeMap<String,String>)->bool{q.get("state")==Some(&flow.csrf)}
pub(super) fn callback(a:&str,input:&Json)->bool{a=="oauth_return"||matches!(a,"network_result"|"failure")&&text(input,"purpose").starts_with("oauth_token:")}
pub(super) fn expected(st:&Json,a:&str,input:&Json)->bool{
 let ticket=owner(st);let Ok(held)=flows().lock()else{return false};let Some(flow)=held.get(&ticket)else{return false};if flow.created.elapsed()>Duration::from_secs(600)||current(st,flow.target).is_err(){return false;}let Ok(p)=current(st,flow.target)else{return false};if flow.binding!=flow_binding(st,flow.target,&p){return false;}
 if a=="oauth_return"{if flow.phase!="browser"||boolean(st,"busy")||text(st,"dialog")!="oauth_wait"{return false;}let uri=text(input,"uri");let Some(q)=uri.strip_prefix(&(flow.redirect.clone()+"?"))else{return false};if uri.contains('#'){return false;}query(q).ok().is_some_and(|q|return_state(flow,&q))}else{matches!(flow.phase.as_str(),"token"|"device_request"|"device_poll")&&boolean(st,"busy")&&!flow.request.is_empty()&&text(input,"purpose")==flow.request}
}
pub(super) fn interrupt(st:&mut Json){if super::super::busy_nav_preview_active(){return;}let ticket=owner(st);put(st,"oauth_pending",Null);let phase=text(get(st,"oauth_expected"),"phase");if let Ok(mut held)=flows().lock(){held.remove(&ticket);}if let Ok(mut map)=loopback_returns().lock(){map.remove(&ticket);}put(st,"oauth_expected",Null);if phase=="token"{put(st,"busy",Bool(false));}if !ticket.is_empty()&&["oauth_wait","oauth_device"].contains(&text(st,"dialog").as_str()){put(st,"dialog",s("oauth_settings"));put(st,"notice",s("Authorization was interrupted; start sign-in again. Existing credentials were retained."));}}
pub(super) fn removed(st:&mut Json,deleted:usize){
 let ticket=owner(st);let mut doomed=Vec::new();
 if let Ok(mut held)=flows().lock(){
  doomed=held.iter().filter(|(_,f)|matches!(f.target,Target::Model(index) if index==deleted)).map(|(k,_)|k.clone()).collect();
  for key in &doomed{held.remove(key);}
  for flow in held.values_mut(){if let Target::Model(index)=flow.target{if index>deleted{flow.target=Target::Model(index-1);}}}
 }
 if let Ok(mut map)=loopback_returns().lock(){for key in &doomed{map.remove(key);}}
 if doomed.iter().any(|key|key==&ticket){put(st,"oauth_pending",Null);put(st,"oauth_expected",Null);put(st,"busy",Bool(false));}
}
pub(crate) fn model_headers(p:&Json)->Vec<(String,String)>{
 if text(get(p,"oauth"),"provider")=="xai"&&boolean(p,"oauth_enabled"){vec![("X-XAI-Token-Auth".into(),"xai-grok-cli".into())]}else{vec![]}
}
pub(super) fn reconcile(st:&mut Json,action:&str){let ticket=owner(st);if ticket.is_empty(){return;}let valid=flows().lock().ok().and_then(|held|held.get(&ticket).map(|f|(f.target,f.binding.clone(),f.phase.clone(),f.created.elapsed(),f.device.as_ref().is_some_and(|d|d.expired()))));let Some((index,bound,phase,age,expired))=valid else{put(st,"oauth_expected",Null);return};let changed=current(st,index).map(|p|flow_binding(st,index,&p)!=bound).unwrap_or(true);if changed||expired||age>Duration::from_secs(600)||["cancel","oauth_cancel"].contains(&action)||((phase=="browser"||phase=="device_wait")&&(boolean(st,"busy")||text(st,"dialog")!=if phase=="browser"{"oauth_wait"}else{"oauth_device"})){interrupt(st);}}
pub(super) fn prepare_resume(st:&mut Json){if text(get(st,"oauth_expected"),"phase")=="device_wait"{return;}let pending=get(st,"oauth_pending").clone();let expected=get(st,"oauth_expected").clone();interrupt(st);if text(&pending,"phase")=="browser"&&text(&expected,"phase")=="browser"&&text(&pending,"ticket")==text(&expected,"ticket"){put(st,"oauth_pending",pending);}}
// A pending browser sign-in is restored only for the destination it was
// started for. The loopback case carries the port the browser was sent to, so
// the same listener is revived and the pending sign-in can still be finished.
fn restore_pending(st:&mut Json,index:Target,bound:String,pending:&Json,age:u64,loopback:bool)->Result<()>{
 let ticket=text(pending,"ticket");let csrf=text(pending,"csrf");let verifier=text(pending,"verifier");let redirect=text(pending,"redirect");
 let mut held=flows().lock().map_err(|_|"Authorization is unavailable")?;held.retain(|_,f|f.created.elapsed()<Duration::from_secs(600));if held.len()>=4{return Err("Authorization sessions are occupied".into());}held.insert(ticket.clone(),Flow{target:index,binding:bound,csrf,verifier,redirect,phase:"browser".into(),refresh:false,model:None,context:String::new(),dialog:s("oauth_settings"),created:Instant::now().checked_sub(Duration::from_secs(age)).ok_or("Pending authorization age is invalid")?,device:None,request:String::new(),loopback});drop(held);select_target(st,index);put(st,"oauth_expected",obj(vec![("ticket",s(&ticket)),("phase",s("browser"))]));put(st,"dialog",s("oauth_wait"));put(st,"notice",s("Pending sign-in restored; complete its matching browser return or cancel authorization"));Ok(())
}
// A loopback record names the port the browser was given. Rebinding that port
// is what makes the pending sign-in resumable after a restart. A record with
// no port is not a loopback one and keeps the existing scheme return path.
fn recover_loopback(st:&mut Json,pending:&Json)->Option<Result<()>>{
 let port=match get(pending,"port"){
  Null=>return None,
  Num(value)|Str(value)=>match value.parse::<u16>(){Ok(0)=>return None,Ok(port)=>port,Err(_)=>return Some(Err("Pending authorization port is invalid".into()))},
  _=>return Some(Err("Pending authorization port is invalid".into())),
 };
 Some((||->Result<()>{
  if pending.string().len()>4096||text(pending,"phase")!="browser"{return Err("Pending authorization is invalid".into());}let ticket=text(pending,"ticket");let csrf=text(pending,"csrf");let verifier=text(pending,"verifier");for value in [&ticket,&csrf,&verifier]{if value.len()!=43||!value.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b)){return Err("Pending authorization proof is invalid".into());}}
  let age=epoch()?.checked_sub(number(pending,"created")as u64).filter(|age|*age<600).ok_or("Pending authorization expired")?;let index=Target::recover(pending)?;let p=current(st,index)?;configuration(get(&p,"oauth"))?;let bound=flow_binding(st,index,&p);if text(pending,"binding")!=bound||text(pending,"redirect")!=loopback_uri(port){return Err("Pending authorization destination changed".into());}
  // A listener that already serves this ticket keeps the port it holds.
  let live=listeners().lock().ok().and_then(|map|map.get(&ticket).copied());
  if live!=Some(port){spawn_loopback(&ticket,Some(port))?;}
  restore_pending(st,index,bound,pending,age,true)
 })())
}
pub(super) fn recover(st:&mut Json){
 device_authorization::recover(st);
 let pending=get(st,"oauth_pending").clone();if pending==Null{return;}
 if let Some(outcome)=recover_loopback(st,&pending){if let Err(reason)=outcome{interrupt(st);put(st,"dialog",s("oauth_settings"));put(st,"notice",s(&format!("{reason}; start sign-in again. Existing credentials were retained.")));}return;}
 let restored=(||->Result<()>{
  if pending.string().len()>4096||text(&pending,"phase")!="browser"{return Err("Pending authorization is invalid".into());}let ticket=text(&pending,"ticket");let csrf=text(&pending,"csrf");let verifier=text(&pending,"verifier");for value in [&ticket,&csrf,&verifier]{if value.len()!=43||!value.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b)){return Err("Pending authorization proof is invalid".into());}}
  let age=epoch()?.checked_sub(number(&pending,"created")as u64).filter(|age|*age<600).ok_or("Pending authorization expired")?;let index=Target::recover(&pending)?;let p=current(st,index)?;configuration(get(&p,"oauth"))?;let bound=flow_binding(st,index,&p);if text(&pending,"binding")!=bound||text(&pending,"redirect")!=scheme_return(st).unwrap_or_default(){return Err("Pending authorization destination changed".into());}
  restore_pending(st,index,bound,&pending,age,false)?;Ok(())
 })();if let Err(reason)=restored{interrupt(st);put(st,"dialog",s("oauth_settings"));put(st,"notice",s(&format!("{reason}; start sign-in again. Existing credentials were retained.")));}
}
fn token_request(st:&mut Json,ticket:&str,cfg:&Json,fields:Vec<(&str,String)>)->Result<Json>{
 let (target,refresh,model,device_start)=flows().lock().map_err(|_|"Authorization is unavailable")?
  .get(ticket).map(|f|(f.target,f.refresh,f.model.is_some(),f.phase=="device_request")).ok_or("Authorization session expired")?;
 let endpoint=text(cfg,if device_start{"device_endpoint"}else{"token_endpoint"});
 let body=fields.into_iter().map(|(k,v)|format!("{}={}",network::encoded(k),network::encoded(&v))).collect::<Vec<_>>().join("&");
 let mut effect=network::wire(&endpoint,boolean(cfg,"plain"),"POST",&body,vec![("Content-Type","application/x-www-form-urlencoded".into())])?;
 if target==Target::Storage&&boolean(&effect,"tls"){
  let storage=current(st,target)?;
  let route=network::url(&text(&storage,"url"),boolean(&storage,"plain"))?;
  // Apply the configured storage identity only on the same HTTPS route.
  // An independently configured authorization server keeps its own identity.
  if route.tls&&route.host.eq_ignore_ascii_case(&text(&effect,"host"))&&usize::from(route.port)==number(&effect,"port"){
   network::tls_identity(&mut effect,&text(&storage,"tls_name"))?;
  }
 }
 let purpose=format!("oauth_token:{}",secret()?);
 flows().lock().map_err(|_|"Authorization is unavailable")?.get_mut(ticket).ok_or("Authorization session expired")?.request=purpose.clone();
 put(st,"oauth_pending",Null);
 put(&mut effect,"purpose",s(&purpose));
 put(&mut effect,"limit",Num("65536".into()));
 select_target(st,target);
 if refresh{refresh_state(st,target,true)?;}
 put(st,"busy",Bool(true));
 if !model{put(st,"dialog",s("oauth_wait"));}
 put(st,"oauth_expected",obj(vec![("ticket",s(ticket)),("phase",s("token"))]));
 put(st,"notice",s("Completing connection authorization"));
 Ok(effect)
}
fn grok_oauth(client:&str)->Json{obj(vec![("authorization_endpoint",s("https://auth.x.ai/oauth2/authorize")),("device_endpoint",s("https://auth.x.ai/oauth2/device/code")),("token_endpoint",s("https://auth.x.ai/oauth2/token")),("client_id",s(client)),("scope",s("openid profile email offline_access grok-cli:access api:access")),("issuer",s("https://auth.x.ai")),("provider",s("xai")),("redirect_mode",s("loopback"))])}
fn finish_profile(p:&Json)->Result<Json>{let mut p=crate::provider::normalized(p)?;if text(&p,"hosted_identity").is_empty(){put(&mut p,"hosted_identity",crate::hosted_search::identity()?);}let binding=crate::hosted_search::binding(&p);put(&mut p,"hosted_binding",binding);Ok(p)}
pub(crate) fn ensure_grok(st:&mut Json)->Result<usize>{
 let client=grok_client().ok_or("Grok sign-in requires an xAI OAuth client registered for RLLM. Configure an xAI API-key connection instead.")?;
 if interaction::locked(st){return Err("Finish or cancel the current operation before changing authorization".into());}
 let mut list=array(st,"profiles");
 let found=list.iter().position(|p| text(get(p,"oauth"),"client_id")==client
     && text(p,"endpoint")=="https://cli-chat-proxy.grok.com/v1/chat/completions");
 let index=if let Some(index)=found{
  let mut p=list[index].clone();put(&mut p,"oauth",grok_oauth(client));
  if text(&p,"endpoint").trim().is_empty(){put(&mut p,"endpoint",s("https://cli-chat-proxy.grok.com/v1/chat/completions"));}
  crate::provider::migrate_xai(&mut p);
  if text(&p,"name").trim().is_empty(){put(&mut p,"name",s("Grok"));}
  if text(&p,"protocol").trim().is_empty(){put(&mut p,"protocol",s("chat"));}
  list[index]=finish_profile(&p)?;index
 }else{
  if list.len()>=32{return Err("Maximum 32 connections".into());}
  list.push(finish_profile(&obj(vec![("name",s("Grok")),("protocol",s("chat")),("endpoint",s("https://cli-chat-proxy.grok.com/v1/chat/completions")),("model",s(crate::provider::OFFLINE_FALLBACK)),("oauth",grok_oauth(client))]))?);
  list.len()-1
 };
 put(st,"profiles",Arr(list));select_primary(st,index)?;select_target(st,Target::Model(index));put(st,"form_inputs",Null);put(st,"capability_mode",s("assisted"));Ok(index)
}
// The browser returns to a local port the product owns. That port is part of the
// redirect the authorization server was given, so a resumed sign-in revives the
// same port instead of leaving the browser aimed at a listener that is gone.
fn loopback_uri(port:u16)->String{format!("http://127.0.0.1:{port}/callback")}
fn spawn_loopback(ticket:&str,port:Option<u16>)->Result<u16>{
 let address=match port{Some(value)=>format!("127.0.0.1:{value}"),None=>"127.0.0.1:0".into()};
 let listener=std::net::TcpListener::bind(&address).map_err(|e|format!("Loopback sign-in could not start: {e}"))?;
 listener.set_nonblocking(true).map_err(|e|format!("Loopback sign-in could not start: {e}"))?;
 let port=listener.local_addr().map_err(|e|format!("Loopback sign-in could not start: {e}"))?.port();
 if let Ok(mut map)=loopback_returns().lock(){if map.len()>=8{map.clear();}}
 let ticket=ticket.to_string();
 if let Ok(mut map)=listeners().lock(){map.insert(ticket.clone(),port);}
 std::thread::Builder::new().name("rllm-oauth-loopback".into()).spawn(move||{
  let deadline=Instant::now()+Duration::from_secs(600);let mut accepted=None;
  while Instant::now()<deadline{
   match listener.accept(){
    Ok((stream,addr))=>{if addr.ip().is_loopback(){accepted=Some(stream);break;}},
    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{std::thread::sleep(Duration::from_millis(50));},
    Err(_)=>break,
   }
  }
  let Some(mut stream)=accepted else{if let Ok(mut map)=listeners().lock(){map.remove(&ticket);}return;};
  let _=stream.set_read_timeout(Some(Duration::from_secs(5)));let _=stream.set_write_timeout(Some(Duration::from_secs(5)));
  let mut buf=[0u8;8192];let mut n=0usize;
  while n<buf.len(){match stream.read(&mut buf[n..]){Ok(0)=>break,Ok(k)=>{n+=k;if buf[..n].windows(4).any(|w|w==b"\r\n\r\n"){break;}},Err(_)=>break,}}
  let head=String::from_utf8_lossy(&buf[..n]);let request=head.lines().next().unwrap_or("");let target=request.split_whitespace().nth(1).unwrap_or("");
  if request.starts_with("GET ")&&target.starts_with("/callback?")&&target.len()<=4096&&!target.contains('#'){if let Ok(mut map)=loopback_returns().lock(){map.insert(ticket.clone(),format!("http://127.0.0.1:{port}{target}"));}}
  let body="Return to RLLM. This window can be closed.";
  let resp=format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
  let _=stream.write_all(resp.as_bytes());
  if let Ok(mut map)=listeners().lock(){map.remove(&ticket);}
 }).map_err(|e|format!("Loopback sign-in could not start: {e}"))?;
 Ok(port)
}
pub(super) fn handles(a:&str,input:&Json)->bool{callback(a,input)||["storage_oauth_settings","oauth_settings","oauth_save","oauth_sign_in","oauth_refresh","oauth_cancel","oauth_key_mode","oauth_device_start","oauth_device_poll","oauth_device_open","oauth_grok","oauth_loopback_finish"].contains(&a)}
pub(super) fn event(st:&mut Json,a:&str,input:&Json)->Result<Json>{
 if matches!(a,"storage_oauth_settings"|"oauth_settings"){if interaction::locked(st){return Err("Finish or cancel the current operation before changing authorization".into());}let target=if a=="storage_oauth_settings"{Target::Storage}else{Target::Model(harness::route(st,"primary")?)};current(st,target)?;if target==Target::Storage{voice::interrupt(st);}interrupt(st);select_target(st,target);put(st,"dialog",s("oauth_settings"));return Ok(Null);}
 if matches!(a,"oauth_device_poll"|"oauth_device_open"){return device_authorization::action(st,a);}
 if a=="oauth_cancel"{let token=text(get(st,"oauth_expected"),"phase")=="token";interrupt(st);put(st,"dialog",s("oauth_settings"));put(st,"notice",s("Authorization cancelled; existing credentials were retained"));return Ok(if token{obj(vec![("kind",s("cancel"))])}else{Null});}
 if a=="oauth_return"||a=="oauth_loopback_finish"{
  let ticket=owner(st);let uri=if a=="oauth_loopback_finish"{let found=loopback_returns().lock().ok().and_then(|mut map|map.remove(&ticket));let Some(uri)=found else{put(st,"notice",s("The browser has not returned yet. Complete sign-in in the browser, then choose Complete browser sign-in."));return Ok(Null);};uri}else{text(input,"uri")};let mut held=flows().lock().map_err(|_|"Authorization is unavailable")?;let flow=held.get_mut(&ticket).ok_or("Authorization session expired")?;let q=query(uri.strip_prefix(&(flow.redirect.clone()+"?")).ok_or("Authorization return differs")?)?;if !return_state(flow,&q){drop(held);put(st,"notice",s("Authorization return state does not match this sign-in; no code was exchanged and authorization was not cancelled"));return Ok(Null);}let p=current(st,flow.target)?;let cfg=get(&p,"oauth");if q.contains_key("error"){drop(held);interrupt(st);put(st,"dialog",s("oauth_settings"));put(st,"notice",s("The authorization server did not grant access; existing credentials were retained"));return Ok(Null);}let issuer=text(cfg,"issuer");if !issuer.is_empty()&&q.get("iss")!=Some(&issuer){return Err("Authorization issuer differs; no code was exchanged".into());}let code=q.get("code").filter(|v|!v.is_empty()&&v.len()<=8192).ok_or("Authorization return has no usable code")?.clone();flow.phase="token".into();let fields=vec![("grant_type","authorization_code".into()),("code",code),("client_id",text(cfg,"client_id")),("redirect_uri",flow.redirect.clone()),("code_verifier",flow.verifier.clone())];drop(held);return token_request(st,&ticket,cfg,fields);
 }
 if callback(a,input){
  let ticket=owner(st);let flow=flows().lock().map_err(|_|"Authorization is unavailable")?.remove(&ticket).ok_or("Authorization session expired")?;put(st,"oauth_expected",Null);put(st,"busy",Bool(false));put(st,"dialog",if flow.model.is_some(){flow.dialog.clone()}else{s("oauth_settings")});if a=="failure"{if flow.refresh&&get(input,"sent")==&Bool(false){refresh_state(st,flow.target,false)?;}let reason="Authorization exchange did not complete. It was not replayed; existing credentials remain. Sign in again if refresh no longer works.";if flow.model.is_some(){return Err(reason.into());}put(st,"notice",s(reason));return Ok(Null);}
  let encoded=field(input,"data")?;if encoded.len()>87384{return Err("Authorization response exceeds64KiB".into());}let raw=network::unbase64(encoded)?;if raw.len()>65536{return Err("Authorization response exceeds64KiB".into());}let(status,body)=network::decoded_authorization(&raw)?;let response=parse(&body)?;let flow=if flow.device.is_some(){match device_authorization::response(st,&ticket,flow,status,&response)?{Some(f)=>f,None=>return Ok(Null)}}else{flow};if status!=200{return Err(format!("Authorization server refused the token exchange (HTTP{status}); existing credentials were retained"));}if get(&response,"error")!=&Null{return Err("Authorization server returned an error; existing credentials were retained".into());}if !text(&response,"token_type").eq_ignore_ascii_case("Bearer"){return Err("Authorization server returned an unsupported token type; existing credentials were retained".into());}let access=text(&response,"access_token");let refresh=refresh_credential(&response)?;if access.len()>8192||!bearer(&access)||refresh.len()>8192||refresh.chars().any(char::is_control){return Err("Authorization server returned invalid credentials".into());}
  if flow.model.is_some()&&flow.context!=model_context(st){return Err("The pending model context changed during authorization refresh; no model request was sent".into());}let mut p=current(st,flow.target)?;let before=p.clone();let old=get(&p,"oauth_tokens");let refresh=if flow.refresh&&refresh.is_empty()&&text(old,"binding")==connection_binding(flow.target,&p){text(old,"refresh_token")}else{refresh};let expiry=match get(&response,"expires_in"){Null=>0,Num(v)=>epoch()?.checked_add(v.parse::<u64>().map_err(|_|"Invalid token lifetime")?).ok_or("Invalid token lifetime")?,_=>return Err("Authorization lifetime must be an integer".into())};let identity=if flow.refresh&&!text(old,"identity").is_empty(){text(old,"identity")}else{secret()?};let mut tokens=obj(vec![("identity",s(&identity)),("access_token",s(&access)),("refresh_token",s(&refresh)),("expires_at",Num(expiry.to_string())),("binding",s(&connection_binding(flow.target,&p)))]);if flow.target==Target::Storage{put(&mut tokens,"storage_connection",network::storage_oauth_context(&p));}if flow.refresh{renewal(old,&tokens);}put(&mut p,"oauth_tokens",tokens.clone());put(&mut p,"oauth_enabled",Bool(true));if let Target::Model(index)=flow.target{if flow.refresh{renew_hosted(st,index,&before,&p);}if number(st,"edit_index")==index&&binding(get(st,"edit"))==binding(&p){let mut e=get(st,"edit").clone();put(&mut e,"oauth_tokens",tokens);put(&mut e,"oauth_enabled",Bool(true));put(st,"edit",e);}}save_current(st,flow.target,p)?;select_target(st,flow.target);if let Some(hosted)=flow.model{return if hosted{super::hosted_continue_request(st,true)}else{super::model_request_at(st,flow.target.model()?,true)};}put(st,"notice",s("Connection authorization saved in encrypted app state; API-key credentials were retained"));if let Target::Model(index)=flow.target{let p=current(st,flow.target)?;if is_grok(&p){put(st,"model_list_default",Bool(!flow.refresh));connection_menu::open_model_editor(st,index);let effect=connection_menu::probe_at(st,index,!flow.refresh)?;put(st,"busy",Bool(true));return Ok(effect);}}return Ok(Null);
 }
 if a=="oauth_grok"{ensure_grok(st)?;}
 if interaction::locked(st){return Err("Finish or cancel the current operation before changing authorization".into());}let index=selected(st)?;let mut p=current(st,index)?;
 match a{
  "oauth_settings"=>{put(st,"dialog",s("oauth_settings"));},
  "oauth_save"=>{let mut cfg=get(&p,"oauth").clone();if cfg==Null{cfg=obj(vec![]);}for key in ["authorization_endpoint","device_endpoint","token_endpoint","client_id","scope","issuer","plain"]{if get(input,key)!=&Null{put(&mut cfg,key,get(input,key).clone());}else if get(get(st,"form_inputs"),key)!=&Null{put(&mut cfg,key,get(get(st,"form_inputs"),key).clone());}}configuration(&cfg)?;interrupt(st);put(&mut p,"oauth",cfg);save_current(st,index,p)?;put(st,"notice",s("Authorization settings saved; changed settings require a fresh sign-in"));put(st,"dialog",s("oauth_settings"));},
  "oauth_key_mode"=>{interrupt(st);put(&mut p,"oauth_enabled",Bool(false));save_current(st,index,p)?;put(st,"notice",s("Connection uses its existing manually configured credentials; saved authorization credentials remain encrypted"));},
  "oauth_sign_in"|"oauth_refresh"|"oauth_device_start"|"oauth_grok"=>{
   let cfg=get(&p,"oauth");
   if matches!(a,"oauth_sign_in"|"oauth_device_start") && text(cfg,"client_id")==LEGACY_GROK_CLIENT && text(cfg,"provider")=="xai" {
       return Err("The saved Grok Build client belongs to xAI. Use an xAI API-key connection or a registered RLLM client for a new sign-in.".into());
   }
   configuration(cfg)?;unchanged(st,input,cfg)?;let device=a=="oauth_device_start"||a=="oauth_grok";if !matches!(a,"oauth_refresh")&&text(cfg,if device{"device_endpoint"}else{"authorization_endpoint"}).is_empty(){return Err("Configure the endpoint for this authorization method first".into());}interrupt(st);let ticket=secret()?;let csrf=secret()?;let verifier=secret()?;let refresh=a=="oauth_refresh";let use_loopback=!refresh&&!device&&(text(cfg,"redirect_mode")=="loopback"||scheme_return(st).is_none());let redirect=scheme_return(st).unwrap_or_default();let mut held=flows().lock().map_err(|_|"Authorization is unavailable")?;held.retain(|_,f|f.created.elapsed()<Duration::from_secs(600));if held.len()>=4{return Err("Authorization sessions are occupied".into());}if refresh{let tokens=get(&p,"oauth_tokens");if boolean(tokens,"refresh_uncertain"){return Err("The previous refresh outcome is unconfirmed; sign in again instead of replaying that credential".into());}if text(tokens,"binding")!=connection_binding(index,&p)||text(tokens,"refresh_token").is_empty(){return Err("This connection has no matching refresh credential; sign in again".into());}}
   held.insert(ticket.clone(),Flow{target:index,binding:flow_binding(st,index,&p),csrf:csrf.clone(),verifier:verifier.clone(),redirect:redirect.clone(),phase:if refresh{"token"}else if device{"device_request"}else{"browser"}.into(),refresh,model:None,context:String::new(),dialog:get(st,"dialog").clone(),created:Instant::now(),device:if device{Some(device_authorization::Device::new())}else{None},request:String::new(),loopback:use_loopback});drop(held);
   if device{return token_request(st,&ticket,cfg,vec![("client_id",text(cfg,"client_id")),("scope",text(cfg,"scope"))]);}
   if refresh{return token_request(st,&ticket,cfg,vec![("grant_type","refresh_token".into()),("refresh_token",text(get(&p,"oauth_tokens"),"refresh_token")),("client_id",text(cfg,"client_id"))]);}
   let mut port=0u16;
   let redirect=if use_loopback{match spawn_loopback(&ticket,None){Ok(value)=>{port=value;let uri=loopback_uri(value);flows().lock().map_err(|_|"Authorization is unavailable")?.get_mut(&ticket).ok_or("Authorization session expired")?.redirect=uri.clone();uri}Err(error)=>{if let Ok(mut held)=flows().lock(){held.remove(&ticket);}return Err(error);}}}else{redirect};
   // The pending record is what a restarted host reads back. A loopback sign-in
   // keeps the bound port in it, because the browser was sent to that port.
   let mut pending=obj(vec![("phase",s("browser")),("ticket",s(&ticket)),("target",s(index.kind())),("index",index.pending_index()),("binding",s(&flow_binding(st,index,&p))),("csrf",s(&csrf)),("verifier",s(&verifier)),("redirect",s(&redirect)),("created",Num(epoch()?.to_string()))]);
   if port>0{put(&mut pending,"port",Num(port.to_string()));}
   put(st,"oauth_pending",pending);
   let mut url=text(cfg,"authorization_endpoint");let separator=if url.contains('?'){"&"}else{"?"};url.push_str(separator);let mut fields=vec![("response_type","code".into()),("client_id",text(cfg,"client_id")),("redirect_uri",redirect),("scope",text(cfg,"scope")),("state",csrf),("code_challenge",challenge(&verifier)?),("code_challenge_method","S256".into())];if text(cfg,"provider")=="xai"{fields.push(("nonce",secret()?));fields.push(("referrer","rllm".into()));}url.push_str(&fields.into_iter().map(|(k,v)|format!("{k}={}",network::encoded(&v))).collect::<Vec<_>>().join("&"));put(st,"oauth_expected",obj(vec![("ticket",s(&ticket)),("phase",s("browser"))]));put(st,"dialog",s("oauth_wait"));return Ok(obj(vec![("kind",s("oauth_browser")),("url",s(&url))]));
  },_=>return Err("Unknown authorization action".into())
 }Ok(Null)
}
pub(super) fn dialog(st:&Json)->Option<Json>{let d=text(st,"dialog");if d=="oauth_device"{return Some(device_authorization::dialog(st));}if !["oauth_settings","oauth_wait"].contains(&d.as_str()){return None;}if d=="oauth_wait"{let loopback=flows().lock().ok().and_then(|m|m.get(&owner(st)).map(|f|f.loopback)).unwrap_or(false);let mut fields=connection_fields(st);fields.push(field_ui("status","Authorization",if loopback{"Complete sign-in in your browser. When that browser returns, choose Complete browser sign-in. Cancelling retains existing credentials."}else{"Complete sign-in in your browser. Only the matching, unexpired return can update this connection. Cancelling retains existing credentials."},"readonly"));let mut buttons=vec![button("Cancel authorization","oauth_cancel")];if loopback{buttons.insert(0,button("Complete browser sign-in","oauth_loopback_finish"));}return Some(modal(if text(st,"oauth_target")=="storage"{"Network storage authorization"}else{"Connection authorization"},fields,buttons));}let target=selected(st).ok();let p=target.and_then(|owner|current(st,owner).ok()).unwrap_or(Null);let cfg=get(&p,"oauth");let status=if boolean(&p,"oauth_enabled"){if target==Some(Target::Storage){network::storage_authorization(&p)}else{authorization(&p)}.map(|_|"Authorized".to_string()).unwrap_or_else(|e|e)}else{"Manually configured credentials are active".into()};let mut fields=connection_fields(st);fields.extend(vec![field_ui("status","Current authorization",&status,"readonly"),field_ui("redirect","Register this redirect URI with your authorization server",&redirect_hint(st),"readonly")]);for(key,label)in[("authorization_endpoint","Browser authorization endpoint (optional)"),("device_endpoint","Device authorization endpoint (optional)"),("token_endpoint","Token endpoint"),("client_id","Public client identifier"),("scope","Requested scopes"),("issuer","Expected authorization issuer (optional)")]{fields.push(field_ui(key,label,&text(cfg,key),"text"));}fields.push(field_ui("plain","Allow unencrypted authorization on a trusted private server",if boolean(cfg,"plain"){"true"}else{"false"},"check"));Some(modal(if target==Some(Target::Storage){"Network storage authorization"}else{"Connection authorization"},fields,{let mut buttons=if target!=Some(Target::Storage)&&grok_client().is_some(){vec![button("Sign in to Grok","oauth_grok")]}else{vec![]};buttons.extend([button("Save authorization settings","oauth_save"),button("Sign in with browser","oauth_sign_in"),button("Sign in with device code","oauth_device_start"),button("Refresh authorization","oauth_refresh"),button(if target==Some(Target::Storage){"Use saved key or username/password"}else{"Use existing API-key settings"},"oauth_key_mode"),button("Close","close")]);buttons}))}
