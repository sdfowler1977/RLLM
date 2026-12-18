#[path="transfer.rs"] mod transfer;
#[path="spool_seal.rs"] pub(crate) mod spool_seal;
// Recoverable binary project snapshots with source-bound asynchronous replies.
use super::*;
const PREFIX:&str="project_transfer:";
pub(super) fn is_result(i:&Json)->bool{text(i,"purpose").starts_with(PREFIX)}
pub(super) fn interrupt(st:&mut Json){let mut p=get(st,"project_transfer").clone();if p!=Null{if text(&p,"phase")!="clearing"{put(&mut p,"phase",s("interrupted"));put(&mut p,"purpose",Null);}put(st,"project_transfer",p);}put(st,"project_prepare",Null);}
pub(super) fn start(st:&mut Json)->Result<Json>{start_destination(st,false)}
pub(super) fn start_default(st:&mut Json)->Result<Json>{start_destination(st,boolean(get(st,"drive"),"phone_default"))}
fn native_folder(path:&str)->bool {
 if path.is_empty()||path.chars().any(char::is_control){return false;}
 // Windows measures extended paths in UTF-16 units. A byte cap refuses valid non-ASCII names.
 #[cfg(windows)]
 {let mut units=0usize;for ch in path.chars(){units=units.saturating_add(ch.len_utf16());if units>32767{return false;}}}
 #[cfg(not(windows))]
 {if path.len()>32767{return false;}}
 let native=Path::new(path);
 if native.components().any(|part| matches!(part, std::path::Component::CurDir|std::path::Component::ParentDir)){return false;}
 #[cfg(windows)]
 {use std::path::{Component,Prefix};
  crate::host_fs::windows_folder_path(path)&&native.is_absolute()&&
   matches!(native.components().next(),Some(Component::Prefix(prefix))
    if matches!(prefix.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)|Prefix::UNC(..)|Prefix::VerbatimUNC(..)))
 }
 #[cfg(not(windows))]
 {native.is_absolute()}
}
pub(super) fn device_destination(st:&Json,path:&str)->Result<()> {
 if path.starts_with("content://"){return Ok(());}
 if !native_folder(path){return Err("Grant a device folder before saving a project there".into());}
 #[cfg(target_os="android")]
 crate::host_fs::folder_permission(false,path,boolean(st,"phone_access_granted")).map_err(str::to_string)?;
 #[cfg(not(target_os="android"))]
 {let _=st;crate::host_fs::folder_permission(cfg!(windows),path,false).map_err(|_| "Grant a device folder before saving a project there")?;}
 Ok(())
}
fn start_destination(st:&mut Json,phone:bool)->Result<Json>{destination(st,phone,true)}
fn destination(st:&mut Json,phone:bool,inline:bool)->Result<Json>{
 if get(st,"project_transfer")!=&Null{return Err("A project snapshot is pending; verify or retry it before preparing another".into());}
 let tree=if phone {
  workspace::check_tool(st,"phone_write")?;
  let tree=text(st,"phone_uri");device_destination(st,&tree)?;s(&tree)
 } else {drive_root(st)?;Null};
 let ticket=format!("{}-{}",now(),SERIAL.fetch_add(1,std::sync::atomic::Ordering::Relaxed));
 put(st,"project_prepare",obj(vec![("connection",get(st,"drive").clone()),("phone",Bool(phone)),("tree",tree),("ticket",s(&ticket))]));
 put(st,"busy",Bool(true));
 if inline {
  match try_native_project_save(st){Ok(Some(done))=>return Ok(done),Ok(None)=>{},Err(error)=>{clear_prepare(st);return Err(error);}}
  if cfg!(target_os="android"){
   match try_android_large_archive(st){Ok(Some(done))=>return Ok(done),Ok(None)=>{},Err(error)=>{clear_prepare(st);return Err(error);}}
  }
 }
 Ok(obj(vec![("kind",s("archive_drive")),("ticket",s(&ticket)),("prepare",get(st,"project_prepare").clone())]))
}
fn clear_prepare(st:&mut Json){put(st,"project_prepare",Null);put(st,"busy",Bool(false));}
/// Bytes stored inside saved state and sent as one inline body. Larger project ZIPs use a chunked record.
const INLINE_SNAPSHOT_BYTES:usize=5*1024*1024;
fn native_readback_limit()->u64{
 let real=crate::archive::project_budget().min(256*1024*1024);
  real
}
/// Generic directory, no-follow and close-on-exec bits. `host_fs::open_at` maps these
/// for the host. Passing already-mapped ARM values is translated a second time.
fn directory_open_flags()->i32{0x10000|0x20000|0x80000}
fn create_snapshot_flags()->i32{2|0x40|0x80|0x20000|0x800|0x80000}
fn read_snapshot_flags()->i32{0x20000}
fn single_snapshot_name(name:&str)->Result<()>{
 if name.is_empty()||name.len()>255||name=="."||name==".."||name.contains('/')||name.contains('\\')||name.contains('\0')||name.chars().any(char::is_control){
  return Err("Choose a filename inside the selected folder".into());
 }
 Ok(())
}
fn snapshot_deadline(bytes:u64)->std::time::Instant{
 let steps=bytes.saturating_add(262143)/262144;
 std::time::Instant::now()+std::time::Duration::from_secs(steps.saturating_add(120).min(900))
}
fn ensure_running(deadline:std::time::Instant)->Result<()>{
 if crate::execution::cancelled(){return Err("Project snapshot was cancelled; it was not reported as saved".into());}
 if std::time::Instant::now()>=deadline{return Err("Project snapshot exceeded its time bound; it was not reported as saved".into());}
 Ok(())
}
fn open_directory_chain(path:&Path)->Result<std::fs::File>{
 if crate::execution::cancelled(){return Err("Project snapshot was cancelled; it was not reported as saved".into());}
 let absolute=std::path::absolute(path).map_err(|e|e.to_string())?;
 if !absolute.is_dir(){return Err("Grant a device folder before saving a project there".into());}
 #[cfg(windows)]
 {
  use std::os::windows::fs::MetadataExt;
  let mut components=absolute.components();
  let Some(std::path::Component::Prefix(prefix))=components.next() else{return Err("Choose a device folder".into());};
  if components.next()!=Some(std::path::Component::RootDir){return Err("Choose a device folder".into());}
  let mut volume=std::path::PathBuf::from(prefix.as_os_str());
  volume.push(std::path::Path::new(r"\"));
  let mut directory=crate::host_fs::desktop_options().read(true).open(&volume).map_err(|e|e.to_string())?;
  for part in components{
   if crate::execution::cancelled(){return Err("Project snapshot was cancelled; it was not reported as saved".into());}
   let std::path::Component::Normal(name)=part else{return Err("Choose a device folder".into());};
   let text=name.to_str().ok_or("Choose a device folder")?;
   directory=crate::host_fs::open_at(&directory,text.as_bytes(),directory_open_flags()).map_err(|e|e.to_string())?;
   let meta=directory.metadata().map_err(|e|e.to_string())?;
   if !meta.is_dir()||meta.file_attributes()&0x400!=0{return Err("Choose a device folder".into());}
  }
  Ok(directory)
 }
 #[cfg(not(windows))]
 {
  use std::os::unix::ffi::OsStrExt;
  let mut directory=std::fs::File::open("/").map_err(|e|e.to_string())?;
  for part in absolute.components(){
   if crate::execution::cancelled(){return Err("Project snapshot was cancelled; it was not reported as saved".into());}
   match part{
    std::path::Component::Normal(name)=>{
     directory=crate::host_fs::open_at(&directory,name.as_bytes(),directory_open_flags()).map_err(|e|e.to_string())?;
     if !directory.metadata().map_err(|e|e.to_string())?.is_dir(){return Err("Choose a device folder".into());}
    }
    std::path::Component::RootDir|std::path::Component::Prefix(_)=>{}
    _=>return Err("Choose a device folder".into()),
   }
  }
  Ok(directory)
 }
}
fn readback_matches(file:&mut std::fs::File,bytes:&[u8])->Result<()>{
 use std::io::Read;
 if bytes.len() as u64>crate::archive::project_budget(){return Err("Project snapshot exceeds the memory budget".into());}
 let deadline=snapshot_deadline(bytes.len() as u64);
 let mut offset=0usize;
 let mut buf=[0u8;65536];
 while offset<bytes.len(){
  ensure_running(deadline)?;
  let n=(bytes.len()-offset).min(buf.len());
  let end=offset.checked_add(n).ok_or("Project snapshot offset overflow")?;
  file.read_exact(&mut buf[..n]).map_err(|_| "Project snapshot readback differs from the saved archive".to_string())?;
  if buf[..n]!=bytes[offset..end]{return Err("Project snapshot readback differs from the saved archive".into());}
  offset=end;
 }
 ensure_running(deadline)?;
 let mut extra=[0u8;1];
 if file.read(&mut extra).map_err(|e|e.to_string())?!=0{return Err("Project snapshot readback differs from the saved archive".into());}
 Ok(())
}
fn write_and_verify_native(dir:&Path,name:&str,bytes:&[u8])->Result<()>{
 use std::io::{Seek,Write};
 if bytes.len() as u64>crate::archive::project_budget(){return Err("Project snapshot exceeds the memory budget".into());}
 let deadline=snapshot_deadline(bytes.len() as u64);
 ensure_running(deadline)?;
 single_snapshot_name(name)?;
 let parent=open_directory_chain(dir)?;
 let mut file=crate::host_fs::open_at(&parent,name.as_bytes(),create_snapshot_flags()).map_err(|e|format!("New file may be partial: {e}"))?;
 #[cfg(windows)]
 {
  use std::os::windows::fs::MetadataExt;
  let meta=file.metadata().map_err(|e|e.to_string())?;
  if meta.file_attributes()&0x400!=0{return Err("Choose a filename inside the selected folder".into());}
 }
 let mut offset=0usize;
 while offset<bytes.len(){
  ensure_running(deadline)?;
  let n=(bytes.len()-offset).min(65536);
  let end=offset.checked_add(n).ok_or("Project snapshot offset overflow")?;
  file.write_all(&bytes[offset..end]).map_err(|e|format!("New file may be partial: {e}"))?;
  offset=end;
 }
 file.sync_all().and_then(|_|file.rewind()).map_err(|e|format!("New file may be partial: {e}"))?;
 readback_matches(&mut file,bytes)
}
fn commit_native_archive(dir:&Path,name:&str,bytes:&[u8])->Result<()>{
 if (bytes.len() as u64)<=native_readback_limit(){
  return match crate::archive::deliver_native(dir,name,Some(bytes)){
   Ok(Some(found)) if found==bytes=>Ok(()),
   Ok(_)=>Err("Project snapshot readback differs from the saved archive".into()),
   Err(error)=>Err(error),
  };
 }
 write_and_verify_native(dir,name,bytes)?;
  Ok(())
}
/// A project archive must be one the importer accepts: directory records, members and checksums.
/// A local signature plus an empty end record is not enough.
fn project_zip(bytes:&[u8])->Result<()>{
 if bytes.len()<22{return Err("Project archive is not a ZIP; it was not saved".into());}
 let _working=admit_extra(u64::try_from(bytes.len()).map_err(|_| "Project archive is not a ZIP; it was not saved".to_string())?)?;
 match crate::archive::unpack(bytes){
  Ok(entries) if !entries.is_empty()=>Ok(()),
  Ok(_)=>Err("Project archive is not a ZIP; it was not saved".into()),
  Err(error) if error.contains("memory budget")||error.contains("cancelled")||error.contains("time bound")=>Err(error),
  Err(error)=>Err(format!("Project archive is not a ZIP; it was not saved: {error}")),
 }
}
fn base64_chars(len:usize)->Result<u64>{
 let n=u64::try_from(len).map_err(|_| "Pending payload exceeds the memory budget")?;
 n.checked_add(2).map(|n|n/3).and_then(|n|n.checked_mul(4)).ok_or("Pending payload exceeds the memory budget".into())
}
struct BudgetLedger{reserved:u64,inflight:u64}
static BUDGET_GATE:std::sync::Mutex<()>=std::sync::Mutex::new(());
static BUDGET_LEDGER:std::sync::Mutex<BudgetLedger>=std::sync::Mutex::new(BudgetLedger{reserved:0,inflight:0});
fn budget_gate()->std::sync::MutexGuard<'static,()>{BUDGET_GATE.lock().unwrap_or_else(|poison|poison.into_inner())}
fn budget_ledger()->std::sync::MutexGuard<'static,BudgetLedger>{
   {BUDGET_LEDGER.lock().unwrap_or_else(|poison|poison.into_inner())}
}
#[derive(Debug)]
struct BudgetHold{bytes:u64}
impl BudgetHold{
 fn release_locked(&mut self){
  if self.bytes==0{return;}
  let mut ledger=budget_ledger();
  ledger.reserved=ledger.reserved.saturating_sub(self.bytes);
  self.bytes=0;
 }
 fn resize(&mut self,next:u64)->Result<()>{
  let _gate=budget_gate();
  if next==self.bytes{return Ok(());}
  let budget=crate::archive::project_budget();
  if next>budget{return Err("Pending payload exceeds the memory budget".into());}
  if next>self.bytes{
   let add=next-self.bytes;
   match charged_bytes()?.checked_add(add){Some(total) if total<=budget=>{},_=>return Err("Pending payload memory capacity is occupied; retry after active transfers stop".into())}
   let mut ledger=budget_ledger();
   ledger.reserved=ledger.reserved.checked_add(add).ok_or("Pending payload exceeds the memory budget")?;
  }else{
   let mut ledger=budget_ledger();
   ledger.reserved=ledger.reserved.saturating_sub(self.bytes-next);
  }
  self.bytes=next;
  Ok(())
 }
}
impl Drop for BudgetHold{
 fn drop(&mut self){
  if self.bytes==0{return;}
  let _gate=budget_gate();
  self.release_locked();
 }
}
#[derive(Debug)]
struct ChargedBytes{bytes:Vec<u8>,hold:BudgetHold,plain:u64}
impl ChargedBytes{
 fn release_plain_locked(&mut self){
  let release=self.plain.min(self.hold.bytes);
  if release==0{self.plain=0;return;}
  let mut ledger=budget_ledger();
  ledger.reserved=ledger.reserved.saturating_sub(release);
  self.hold.bytes=self.hold.bytes.saturating_sub(release);
  self.plain=0;
 }
}
struct LiveBytes{bytes:Vec<u8>,charged:u64}
impl LiveBytes{
 fn release_locked(&mut self){
  if self.charged==0{return;}
  let mut ledger=budget_ledger();
  ledger.inflight=ledger.inflight.saturating_sub(self.charged);
  self.charged=0;
 }
}
impl Drop for LiveBytes{
 fn drop(&mut self){
  if self.charged==0{return;}
  let _gate=budget_gate();
  self.release_locked();
 }
}
fn charged_bytes()->Result<u64>{
 let parked_sum={let slots=parked().lock().map_err(|_| "Pending payload service unavailable".to_string())?;slots.values().map(|held|held.len() as u64).try_fold(0u64,|sum,n|sum.checked_add(n)).ok_or("Pending payload exceeds the memory budget")?};
 let copied={let held=payloads().lock().map_err(|_| "Pending payload service unavailable".to_string())?;held.values().map(|item|item.bytes.len() as u64).try_fold(0u64,|sum,n|sum.checked_add(n)).ok_or("Pending payload exceeds the memory budget")?};
 let ledger=budget_ledger();
 parked_sum.checked_add(copied).and_then(|n|n.checked_add(ledger.reserved)).and_then(|n|n.checked_add(ledger.inflight)).ok_or("Pending payload exceeds the memory budget".into())
}
fn admit_extra(extra:u64)->Result<BudgetHold>{
 if extra==0{return Ok(BudgetHold{bytes:0});}
 let _gate=budget_gate();
 let budget=crate::archive::project_budget();
 if extra>budget{return Err("Pending payload exceeds the memory budget".into());}
 match charged_bytes()?.checked_add(extra){Some(total) if total<=budget=>{},_=>return Err("Pending payload memory capacity is occupied; retry after active transfers stop".into())}
 let mut ledger=budget_ledger();
 ledger.reserved=ledger.reserved.checked_add(extra).ok_or("Pending payload exceeds the memory budget")?;
 Ok(BudgetHold{bytes:extra})
}
fn present_archive<'a>(inputs:&'a Json)->Result<&'a str>{
 match get(inputs,"archive"){Str(value)=>Ok(value.as_str()),_=>Err("Project archive is missing; it was not saved".into())}
}
fn private_spool_root()->std::path::PathBuf{
 #[cfg(windows)]
 {
  if let Some(path)=std::env::var_os("LOCALAPPDATA"){let path=std::path::PathBuf::from(path);if path.is_absolute(){return path.join("RLLM").join("project-spool");}}
  if let Some(path)=std::env::var_os("USERPROFILE"){let path=std::path::PathBuf::from(path);if path.is_absolute(){return path.join("AppData").join("Local").join("RLLM").join("project-spool");}}
 }
 #[cfg(not(windows))]
 {
  if let Some(path)=std::env::var_os("HOME"){let path=std::path::PathBuf::from(path);if path.is_absolute(){return path.join(".rllm").join("project-spool");}}
 }
 std::env::current_exe().ok().and_then(|path|path.parent().map(|dir|dir.join("project-spool"))).unwrap_or_else(||std::path::PathBuf::from("project-spool"))
}
fn spool_dir()->std::path::PathBuf{
  if let Ok(value)=std::env::var("RLLM_PROJECT_SPOOL"){
  let path=std::path::PathBuf::from(value);
  if path.is_absolute()&&!path.starts_with(std::env::temp_dir())&&!path.components().any(|part|matches!(part,std::path::Component::ParentDir)){return path;}
 }
 private_spool_root()
}
fn spool_file(ticket:&str)->Result<std::path::PathBuf>{
 if ticket.is_empty()||ticket.len()>128||ticket=="."||ticket==".."||ticket=="review"||ticket=="spool.key"||ticket.contains("..")||!ticket.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_.".contains(&b)){
  return Err("Invalid snapshot size or identity".into());
 }
 Ok(spool_dir().join(ticket))
}
#[cfg(windows)]
fn restrict_to_owner(path:&Path)->Result<()>{
 use std::os::windows::ffi::OsStrExt;
 let sddl:Vec<u16>=std::ffi::OsStr::new("D:P(A;;FA;;;OW)").encode_wide().chain(std::iter::once(0)).collect();
 #[link(name="advapi32")]
 unsafe extern "system"{
  fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl:*const u16,revision:u32,sd:*mut *mut std::ffi::c_void,size:*mut u32)->i32;
  fn GetSecurityDescriptorDacl(sd:*mut std::ffi::c_void,present:*mut i32,dacl:*mut *mut std::ffi::c_void,defaulted:*mut i32)->i32;
  fn SetNamedSecurityInfoW(name:*mut u16,object_type:u32,info:u32,owner:*mut std::ffi::c_void,group:*mut std::ffi::c_void,dacl:*mut std::ffi::c_void,sacl:*mut std::ffi::c_void)->u32;
  fn LocalFree(mem:*mut std::ffi::c_void)->*mut std::ffi::c_void;
 }
 let mut descriptor=std::ptr::null_mut();
 let mut size=0u32;
 if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),1,&mut descriptor,&mut size)}==0{
  return Err("Pending payload could not be retained".into());
 }
 let mut present=0i32;
 let mut dacl=std::ptr::null_mut();
 let mut defaulted=0i32;
 let described=unsafe{GetSecurityDescriptorDacl(descriptor,&mut present,&mut dacl,&mut defaulted)};
 if described==0||present==0||dacl.is_null(){
  unsafe{LocalFree(descriptor);}
  return Err("Pending payload could not be retained".into());
 }
 let mut name:Vec<u16>=path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
 let status=unsafe{SetNamedSecurityInfoW(name.as_mut_ptr(),1,4|0x8000_0000,std::ptr::null_mut(),std::ptr::null_mut(),dacl,std::ptr::null_mut())};
 unsafe{LocalFree(descriptor);}
 if status!=0{return Err("Pending payload could not be retained".into());}
 Ok(())
}
fn open_private_dir(path:&Path)->Result<std::fs::File>{
 if path.starts_with(std::env::temp_dir()){return Err("Pending payload could not be retained".into());}
 let directory=spool_seal::open_dir(path)?;
 #[cfg(windows)]
 {restrict_to_owner(path)?;}
 Ok(directory)
}
fn owner_only(path:&Path)->Result<()>{
 #[cfg(unix)]
 {spool_seal::tighten(path)}
 #[cfg(windows)]
 {
  if std::fs::symlink_metadata(path).map(|meta| meta.file_type().is_symlink()).unwrap_or(false){
   return Err("Pending payload could not be retained".into());
  }
  restrict_to_owner(path)
 }
}
fn read_spool_key(dir:&std::fs::File)->Result<[u8;32]>{
 use std::io::Read;
 let mut file=crate::host_fs::open_at(dir,b"spool.key",read_snapshot_flags()).map_err(|e|e.to_string())?;
 let mut key=[0u8;32];
 file.read_exact(&mut key).map_err(|_| "Pending payload could not be retained".to_string())?;
 Ok(key)
}
fn spool_key(dir:&std::fs::File,dir_path:&Path)->Result<[u8;32]>{
 if let Ok(key)=read_spool_key(dir){return Ok(key);}
 let fresh=crate::state_crypto::random_bytes(32)?;
 if fresh.len()!=32{return Err("Pending payload could not be retained".into());}
 let mut key=[0u8;32];
 key.copy_from_slice(&fresh);
 match crate::host_fs::open_at(dir,b"spool.key",create_snapshot_flags()){
  Ok(mut file)=>{
   owner_only(&dir_path.join("spool.key"))?;
   use std::io::Write;
   file.write_all(&key).map_err(|e|e.to_string())?;
   file.sync_all().map_err(|e|e.to_string())?;
   Ok(key)
  }
  Err(_)=>read_spool_key(dir),
 }
}
fn retire_spool(ticket:&str){
 let Ok(path)=spool_file(ticket) else{return;};
 let Some(parent)=path.parent() else{return;};
 let Some(name)=path.file_name().and_then(|name| name.to_str()) else{return;};
 let _=spool_seal::discard(parent,name);
}
fn write_spool(ticket:&str,bytes:&[u8])->Result<()>{
 let path=spool_file(ticket)?;
 let parent=path.parent().ok_or("Pending payload could not be retained")?;
 let dir=open_private_dir(parent)?;
 let seal_len=u64::try_from(bytes.len()).ok().and_then(|n|n.checked_add(64)).ok_or("Pending payload exceeds the memory budget")?;
 let _seal=admit_extra(seal_len)?;
 let key=spool_key(&dir,parent)?;
 let sealed=crate::state_crypto::seal(bytes,&key)?;
 if sealed.len() as u64>seal_len{return Err("Pending payload exceeds the memory budget".into());}
 let deadline=snapshot_deadline(bytes.len() as u64);
 spool_seal::write_spool(parent,ticket,&sealed,|| ensure_running(deadline))?;
 owner_only(&path)?;
 Ok(())
}
fn read_private(dir:&std::fs::File,name:&str,limit:u64)->Result<ChargedBytes>{
 use std::io::Read;
 match spool_seal::classify(dir,name){
  Ok(spool_seal::Kind::File)|Ok(spool_seal::Kind::Absent)=>{}
  _=>return Err("Parked bytes were not retained across restart".into()),
 }
 let mut file=crate::host_fs::open_at(dir,name.as_bytes(),read_snapshot_flags()).map_err(|_| "Parked bytes were not retained across restart".to_string())?;
 let meta=file.metadata().map_err(|e|e.to_string())?;
 if !meta.is_file()||meta.len()>limit||meta.len()<28{return Err("Parked bytes were not retained across restart".into());}
 let len=usize::try_from(meta.len()).map_err(|_| "Pending payload exceeds addressable memory")?;
 let hold=admit_extra(meta.len())?;
 let mut sealed=Vec::new();
 sealed.try_reserve_exact(len).map_err(|_| "Pending payload exceeds the memory budget")?;
 let deadline=snapshot_deadline(meta.len());
 let mut buf=[0u8;65536];
 while sealed.len()<len{
  ensure_running(deadline)?;
  let n=file.read(&mut buf).map_err(|e|e.to_string())?;
  if n==0{return Err("Parked bytes were not retained across restart".into());}
  let end=sealed.len().checked_add(n).ok_or("Project snapshot offset overflow")?;
  if end>len{return Err("Parked bytes were not retained across restart".into());}
  sealed.extend_from_slice(&buf[..n]);
 }
 Ok(ChargedBytes{bytes:sealed,hold,plain:meta.len()})
}
fn reload_spool(ticket:&str,declared:u64)->Result<()>{
 if parked_len(ticket).is_ok(){return Ok(());}
 if declared>crate::archive::project_budget(){return Err("Parked bytes were not retained across restart".into());}
 let path=spool_file(ticket)?;
 let parent=path.parent().ok_or("Parked bytes were not retained across restart")?;
 let dir=open_private_dir(parent).map_err(|_| "Parked bytes were not retained across restart".to_string())?;
 let mut hold=admit_extra(declared)?;
 let sealed=read_private(&dir,ticket,crate::archive::project_budget())?;
 let key=spool_key(&dir,parent).map_err(|_| "Parked bytes were not retained across restart".to_string())?;
 let plain=crate::state_crypto::open(&sealed.bytes,&key).map_err(|_| "Parked bytes were not retained across restart".to_string())?;
 drop(sealed);
 if plain.len() as u64!=declared{return Err("Parked bytes were not retained across restart".into());}
 hold.resize(declared)?;
 let mut charged=ChargedBytes{bytes:plain,hold,plain:declared};
 remember_parked(ticket,&mut charged)
}
fn write_snapshot_file(path:&Path,bytes:&[u8])->Result<()>{
 use std::io::Write;
 let deadline=snapshot_deadline(bytes.len() as u64);
 ensure_running(deadline)?;
 let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|format!("Project archive could not be staged: {e}"))?;
 let mut offset=0usize;
 while offset<bytes.len(){
  ensure_running(deadline)?;
  let n=(bytes.len()-offset).min(65536);
  let end=offset.checked_add(n).ok_or("Project snapshot offset overflow")?;
  file.write_all(&bytes[offset..end]).map_err(|e|format!("Project archive could not be staged: {e}"))?;
  offset=end;
 }
 file.sync_all().map_err(|e|e.to_string())?;
 Ok(())
}
fn android_stage_within_budget(len:u64)->Result<()>{
 if len>crate::archive::project_budget(){return Err("Project ZIP exceeds the memory budget".into());}
 Ok(())
}
fn snapshot_key(path:&Path)->PathBuf{std::path::absolute(path).unwrap_or_else(|_|path.to_path_buf())}
fn staged_snapshots()->&'static std::sync::Mutex<std::collections::BTreeSet<PathBuf>>{
 static STAGED:std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeSet<PathBuf>>>=std::sync::OnceLock::new();
 STAGED.get_or_init(||std::sync::Mutex::new(std::collections::BTreeSet::new()))
}
fn remember_staged_snapshot(path:&Path){
 let mut slots=staged_snapshots().lock().unwrap_or_else(|poison|poison.into_inner());
 slots.insert(snapshot_key(path));
}
fn staged_snapshot_owned(path:&Path)->bool{
 let slots=staged_snapshots().lock().unwrap_or_else(|poison|poison.into_inner());
 slots.contains(&snapshot_key(path))
}
fn forget_staged_snapshot(path:&Path){
 let mut slots=staged_snapshots().lock().unwrap_or_else(|poison|poison.into_inner());
 slots.remove(&snapshot_key(path));
}
fn publish_staged_snapshot(root:&Path,name:&str,bytes:&[u8])->Result<()>{
 let path=root.join(name);
 write_snapshot_file(&path,bytes)?;
 remember_staged_snapshot(&path);
 Ok(())
}
fn review_dir_follows_link(path:&Path)->bool{
 let Ok(meta)=std::fs::symlink_metadata(path) else{return false;};
 if meta.file_type().is_symlink(){return true;}
 #[cfg(windows)]
 {use std::os::windows::fs::MetadataExt;if meta.file_attributes()&0x400!=0{return true;}}
 false
}
fn real_review_dir(root:&Path)->Option<PathBuf>{
 let review=root.join("review");
 if review_dir_follows_link(&review){return None;}
 match std::fs::symlink_metadata(&review){
  Ok(meta)=>{if !meta.is_dir(){return None;}Some(review)}
  Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{
   if std::fs::create_dir(&review).is_err(){return None;}
   if review_dir_follows_link(&review){return None;}
   let meta=std::fs::symlink_metadata(&review).ok()?;
   if !meta.is_dir(){return None;}
   Some(review)
  }
  Err(_)=>None,
 }
}
fn retire_workspace_snapshot(st:&Json,source:&str){
 if source.is_empty()||source.contains('/')||source.contains('\\')||source.contains('\0'){return;}
 let root=text(st,"approval_root");
 if root.is_empty(){return;}
 let path=Path::new(&root).join(source);
 if !staged_snapshot_owned(&path){return;}
 let Ok(meta)=std::fs::symlink_metadata(&path) else{return;};
 if meta.file_type().is_symlink()||!meta.is_file(){return;}
 #[cfg(windows)]
 {use std::os::windows::fs::MetadataExt;if meta.file_attributes()&0x400!=0{return;}}
 let Some(review)=real_review_dir(Path::new(&root)) else{return;};
 if review_dir_follows_link(&review){return;}
 if std::fs::rename(&path,review.join(format!("{source}-{}",now()))).is_ok(){forget_staged_snapshot(&path);}
}
fn try_android_large_archive(st:&mut Json)->Result<Option<Json>>{
 let prepare=get(st,"project_prepare");
 if !boolean(prepare,"phone"){return Ok(None);}
 let tree=text(prepare,"tree");
 if !tree.starts_with("content://"){return Ok(None);}
 let root=text(st,"approval_root");
 if root.is_empty()||!Path::new(&root).is_dir(){return Ok(None);}
 let bytes=match crate::archive::archive(Path::new(&root)){Ok((bytes,_,_))=>bytes,Err(error)=>{clear_prepare(st);return Err(error);}};
 if bytes.len()<=INLINE_SNAPSHOT_BYTES{return Ok(None);}
 if let Err(error)=android_stage_within_budget(bytes.len() as u64){clear_prepare(st);return Err(error);}
 let len=match u64::try_from(bytes.len()){Ok(len)=>len,Err(_)=>{clear_prepare(st);return Err("Project ZIP exceeds the memory budget".into());}};
 let _held=match admit_extra(len){Ok(held)=>held,Err(error)=>{clear_prepare(st);return Err(error);}};
 if let Err(error)=project_zip(&bytes){clear_prepare(st);return Err(error);}
 let ticket=text(prepare,"ticket");
 let name=format!("rllm-snapshot-{ticket}.zip");
 if let Err(error)=publish_staged_snapshot(Path::new(&root),&name,&bytes){clear_prepare(st);return Err(error);}
 drop(bytes);
 let mut prepare=get(st,"project_prepare").clone();
 put(&mut prepare,"artifact",Bool(true));
 put(&mut prepare,"source",s(&name));
 put(&mut prepare,"name",s(&format!("RLLM__Project-Snapshot-{ticket}.zip")));
 put(&mut prepare,"mime",s("application/zip"));
 put(st,"project_prepare",prepare.clone());
 put(st,"notice",s("Reading a bounded project archive for the selected destination"));
 Ok(Some(obj(vec![("kind",s("artifact_file")),("path",s(&name)),("ticket",s(&ticket)),("prepare",prepare)])))
}
#[cfg(windows)]
#[path="secure.rs"]
mod snapshot_tls;
#[cfg(not(windows))]
#[path="tls_client.rs"]
mod resident_tls;
fn resident_https_transport()->&'static str{
 #[cfg(windows)]{"system"}
 #[cfg(not(windows))]{"native"}
}
fn framed_request(connection:&Json,url:&str,method:&str,mime:&str,len:u64)->Result<(network::Url,Vec<u8>)>{
 let plain=boolean(connection,"plain");
 let authorization=network::storage_authorization(connection)?;
 let mut owned=Vec::new();
 if let Some((name,value))=authorization{owned.push((name,value));}
 if method=="PUT"{owned.push(("Content-Type".into(),mime.to_string()));owned.push(("If-None-Match".into(),"*".into()));}
 let refs:Vec<(&str,String)>=owned.iter().map(|(key,value)|(key.as_str(),value.clone())).collect();
 let effect=network::wire(url,plain,method,"",refs)?;
 let framing=text(&effect,"wire");
 let header=if method=="PUT"{
  let next=framing.replacen("Content-Length: 0\r\n",&format!("Content-Length: {len}\r\n"),1);
  if next==framing{return Err("Unable to frame binary request".into());}
  next
 }else{framing};
 Ok((network::url(url,plain)?,header.into_bytes()))
}
static CONNECT_SLOTS:std::sync::OnceLock<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>>=std::sync::OnceLock::new();
fn connect_slots()->&'static std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>{
   {CONNECT_SLOTS.get_or_init(||std::sync::Mutex::new(Vec::new()))}
}
fn reap_connects(slots:&mut Vec<std::thread::JoinHandle<()>>){
 let pending=std::mem::take(slots);
 for handle in pending{
  if handle.is_finished(){let _=handle.join();}else{slots.push(handle);}
 }
}
fn park_connect(handle:std::thread::JoinHandle<()>){
 let mut slots=connect_slots().lock().unwrap_or_else(|poison|poison.into_inner());
 reap_connects(&mut slots);
 slots.push(handle);
}
/// The caller's deadline is the connect's deadline. A timed-out attempt must
/// leave the single slot instead of staying inside the operating system's
/// untimed connect, which would refuse every later save until that call returned.
fn connect_bounded(target:String,deadline:std::time::Instant,block_ms:u64)->std::io::Result<std::net::TcpStream>{
  let _=block_ms;
 let mut last=std::io::Error::new(std::io::ErrorKind::NotFound,"project connect address");
 let mut saw=false;
 for addr in std::net::ToSocketAddrs::to_socket_addrs(target.as_str())?{
  saw=true;
  if std::time::Instant::now()>=deadline{
   return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"project connect deadline"));
  }
  let left=deadline.saturating_duration_since(std::time::Instant::now());
  if left.is_zero(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"project connect deadline"));}
  match std::net::TcpStream::connect_timeout(&addr,left){
   Ok(stream)=>return Ok(stream),
   Err(error)=>last=error,
  }
 }
 if !saw{return Err(last);}
 Err(last)
}
fn connect_until(host:&str,port:u16,deadline:std::time::Instant)->Result<std::net::TcpStream>{
 let target=if host.contains(':'){format!("[{host}]:{port}")}else{format!("{host}:{port}")};
 {
  let mut slots=connect_slots().lock().unwrap_or_else(|poison|poison.into_inner());
  reap_connects(&mut slots);
  if !slots.is_empty(){return Err("A previous connection attempt is still finishing; it was not reported as saved".into());}
 }
 let block_ms=0u64;
 let (tx,rx)=std::sync::mpsc::channel();
 let handle=std::thread::Builder::new().name("project-connect".into()).spawn(move ||{
  let _=tx.send(connect_bounded(target,deadline,block_ms));
 }).map_err(|_| "Project destination was not reached; it was not reported as saved".to_string())?;
 loop{
  if let Err(error)=ensure_running(deadline){park_connect(handle);return Err(error);}
  match rx.recv_timeout(std::time::Duration::from_millis(200)){
   Ok(Ok(stream))=>{let _=handle.join();return Ok(stream);}
   Ok(Err(error))=>{let _=handle.join();return Err(format!("Project destination was not reached: {error}"));}
   Err(std::sync::mpsc::RecvTimeoutError::Timeout)=>continue,
   Err(std::sync::mpsc::RecvTimeoutError::Disconnected)=>{let _=handle.join();return Err("Project destination was not reached; it was not reported as saved".into());}
  }
 }
}
fn read_some(reader:&mut impl std::io::Read,buf:&mut [u8],deadline:std::time::Instant)->Result<usize>{
 loop{
  ensure_running(deadline)?;
  match reader.read(buf){
   Ok(0)=>return Ok(0),
   Ok(n)=>return Ok(n),
   Err(error) if matches!(error.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::TimedOut|std::io::ErrorKind::Interrupted)=>continue,
   Err(error)=>return Err(format!("Project destination closed before the snapshot finished: {error}")),
  }
 }
}
fn response_code(header:&str)->Result<u16>{
 let line=header.split("\r\n").next().unwrap_or("");
 let rest=line.strip_prefix("HTTP/1.1 ").or_else(||line.strip_prefix("HTTP/1.0 ")).ok_or("Invalid HTTP status line")?;
 let code=rest.get(..3).ok_or("Invalid HTTP status line")?;
 if !code.bytes().all(|b|b.is_ascii_digit()){return Err("Invalid HTTP status line".into());}
 let status=code.parse::<u16>().map_err(|_| "Invalid HTTP status line")?;
 if !(100..600).contains(&status){return Err("Invalid HTTP status line".into());}
 Ok(status)
}
fn header_length(header:&str)->Result<Option<usize>>{
 let mut found=None;
 for line in header.split("\r\n").skip(1){
  if line.is_empty(){break;}
  let (name,value)=line.split_once(':').ok_or("Invalid response header")?;
  if name.eq_ignore_ascii_case("transfer-encoding"){return Err("Project destination used an unsupported response framing; it was not reported as saved".into());}
  if !name.eq_ignore_ascii_case("content-length"){continue;}
  if found.is_some(){return Err("Invalid response length".into());}
  let value=value.trim();
  if value.is_empty()||!value.bytes().all(|b|b.is_ascii_digit()){return Err("Invalid response length".into());}
  let n=value.parse::<u64>().map_err(|_| "Invalid response length")?;
  found=Some(usize::try_from(n).map_err(|_| "Invalid response length")?);
 }
 Ok(found)
}
fn consume_body(reader:&mut impl std::io::Read,expect:Option<&[u8]>,prefix:&[u8],length:usize,deadline:std::time::Instant)->Result<()>{
 if let Some(expect)=expect{
  if length!=expect.len()||prefix.len()>length{return Err("Project snapshot readback differs from the saved archive".into());}
  if prefix!=&expect[..prefix.len()]{return Err("Project snapshot readback differs from the saved archive".into());}
  let mut offset=prefix.len();
  let mut buf=[0u8;65536];
  while offset<expect.len(){
   ensure_running(deadline)?;
   let n=(expect.len()-offset).min(buf.len());
   let got=read_some(reader,&mut buf[..n],deadline)?;
   if got==0{return Err("Project snapshot readback differs from the saved archive".into());}
   let end=offset.checked_add(got).ok_or("Project snapshot offset overflow")?;
   if buf[..got]!=expect[offset..end]{return Err("Project snapshot readback differs from the saved archive".into());}
   offset=end;
  }
  return Ok(());
 }
 if length>65536||prefix.len()>length{return Err("Project destination response exceeds its bound; it was not reported as saved".into());}
 let mut left=length-prefix.len();
 let mut buf=[0u8;4096];
 while left>0{
  ensure_running(deadline)?;
  let n=left.min(buf.len());
  let got=read_some(reader,&mut buf[..n],deadline)?;
  if got==0{return Err("Project destination closed before the snapshot finished; it was not reported as saved".into());}
  left=left.checked_sub(got).ok_or("Project snapshot offset overflow")?;
 }
 Ok(())
}
fn read_response(reader:&mut impl std::io::Read,expect:Option<&[u8]>,deadline:std::time::Instant)->Result<u16>{
 let mut pending=Vec::new();
 let mut buf=[0u8;4096];
 let mut informational=0u8;
 loop{
  let header_end=loop{
   if let Some(at)=pending.windows(4).position(|mark|mark==b"\r\n\r\n"){break at;}
   if pending.len()>65536{return Err("HTTP headers exceed bound".into());}
   let n=read_some(reader,&mut buf,deadline)?;
   if n==0{return Err("Project destination closed before the snapshot finished; it was not reported as saved".into());}
   pending.extend_from_slice(&buf[..n]);
  };
  let header=std::str::from_utf8(&pending[..header_end]).map_err(|_| "Invalid response header")?;
  let status=response_code(header)?;
  let body_at=header_end.checked_add(4).ok_or("Project snapshot offset overflow")?;
  let already=pending[body_at..].to_vec();
  if (100..200).contains(&status){
   informational=informational.saturating_add(1);
   if informational>3{return Err("Too many informational responses".into());}
   pending=already;
   continue;
  }
  if status==404{
   let length=header_length(header)?.unwrap_or(0).min(65536);
   let kept=already.len().min(length);
   consume_body(reader,None,&already[..kept],length,deadline)?;
   return Ok(404);
  }
  let length=match (status,header_length(header)?,expect){
   (201|204,None,None)|(201|204,Some(0),None)=>0,
   (_,Some(n),_)=>n,
   _=>return Err("Project destination omitted the response length; it was not reported as saved".into()),
  };
  consume_body(reader,expect,&already,length,deadline)?;
  return Ok(status);
 }
}
fn write_request(link:&mut impl std::io::Write,header:&[u8],body:Option<&[u8]>,deadline:std::time::Instant)->Result<()>{
 link.write_all(header).map_err(|e|format!("Project destination closed before the snapshot finished: {e}"))?;
 let Some(body)=body else{link.flush().map_err(|e|e.to_string())?;return Ok(());};
 let mut offset=0usize;
 while offset<body.len(){
  ensure_running(deadline)?;
  let n=(body.len()-offset).min(65536);
  let end=offset.checked_add(n).ok_or("Project snapshot offset overflow")?;
  link.write_all(&body[offset..end]).map_err(|e|format!("Project destination closed before the snapshot finished: {e}"))?;
  offset=end;
 }
 link.flush().map_err(|e|e.to_string())?;
 Ok(())
}
fn exchange(parsed:&network::Url,tls_name:&str,header:&[u8],body:Option<&[u8]>,expect:Option<&[u8]>,deadline:std::time::Instant)->Result<u16>{
 let mut stream=connect_until(&parsed.host,parsed.port,deadline)?;
 stream.set_read_timeout(Some(std::time::Duration::from_secs(30))).ok();
 stream.set_write_timeout(Some(std::time::Duration::from_secs(30))).ok();
 if !parsed.tls{
  write_request(&mut stream,header,body,deadline)?;
  return read_response(&mut stream,expect,deadline);
 }
 let name=if tls_name.is_empty(){parsed.host.as_str()}else{tls_name};
 #[cfg(windows)]
 {
  let _=resident_https_transport();
  let mut link=snapshot_tls::Secure::open(stream,name).map_err(|e|format!("Project destination was not reached: {e}"))?;
  write_request(&mut link,header,body,deadline)?;
  return read_response(&mut link,expect,deadline);
 }
 #[cfg(not(windows))]
 {
  let _=resident_https_transport();
  let mut link=resident_tls::Client::open(stream,name).map_err(|e|format!("Project destination was not reached: {e}"))?;
  write_request(&mut link,header,body,deadline)?;
  return read_response(&mut link,expect,deadline);
 }
}
fn remote_once(connection:&Json,url:&str,method:&str,mime:&str,body:Option<&[u8]>,expect:Option<&[u8]>,deadline:std::time::Instant)->Result<u16>{
 let len=body.map(|bytes|bytes.len() as u64).unwrap_or(0);
 let (parsed,header)=framed_request(connection,url,method,mime,len)?;
 exchange(&parsed,&text(connection,"tls_name"),&header,body,expect,deadline)
}
fn deliver_remote(connection:&Json,url:&str,mime:&str,bytes:&[u8],phase:&str)->Result<()>{
 let deadline=snapshot_deadline(bytes.len() as u64);
 ensure_running(deadline)?;
 let put=|deadline:std::time::Instant|->Result<()>{
  let status=remote_once(connection,url,"PUT",mime,Some(bytes),None,deadline)?;
  if status!=201&&status!=204{return Err(format!("Project create returned HTTP {status}; it was not reported as saved"));}
  let status=remote_once(connection,url,"GET",mime,None,Some(bytes),deadline)?;
  if status!=200{return Err(format!("Project readback returned HTTP {status}; it was not reported as saved"));}
  Ok(())
 };
 match phase{
  "write"=>put(deadline),
  "verify"=>{
   let status=remote_once(connection,url,"GET",mime,None,Some(bytes),deadline)?;
   if status!=200{return Err(format!("Project readback returned HTTP {status}; it was not reported as saved"));}
   Ok(())
  }
  "probe"=>{
   match remote_once(connection,url,"GET",mime,None,Some(bytes),deadline){
    Ok(200)=>Ok(()),
    Ok(404)=>put(deadline),
    Ok(status)=>Err(format!("Project readback returned HTTP {status}; it was not reported as saved")),
    Err(error)=>Err(error),
   }
  }
  _=>Err("Invalid pending transfer phase".into()),
 }
}
fn finish_held(st:&mut Json,p:&Json,notice:&str)->Result<Json>{
 unpark_transfer(p);
 put(st,"project_transfer",Null);put(st,"project_prepare",Null);put(st,"busy",Bool(false));
 if ["project_transfer","project_transfer_discard_review"].contains(&text(st,"dialog").as_str()){put(st,"dialog",Null);}
 put(st,"notice",s(notice));Ok(Null)
}
fn take_parked(ticket:&str)->Result<LiveBytes>{
 let _gate=budget_gate();
 let mut slots=parked().lock().map_err(|_| "Pending payload service unavailable".to_string())?;
 let bytes=slots.remove(ticket).ok_or("Pending payload is not available for delivery")?;
 let charged=u64::try_from(bytes.len()).map_err(|_| "Pending payload exceeds the memory budget".to_string())?;
 let mut ledger=budget_ledger();
 ledger.inflight=ledger.inflight.checked_add(charged).ok_or("Pending payload exceeds the memory budget")?;
 Ok(LiveBytes{bytes,charged})
}
fn restore_taken(ticket:&str,mut live:LiveBytes){
 let bytes=std::mem::take(&mut live.bytes);
 let _gate=budget_gate();
 if let Ok(mut slots)=parked().lock(){slots.insert(ticket.to_string(),bytes);}
 live.release_locked();
}
fn complete_remote_resident(st:&mut Json,p:&Json,phase:&str)->Result<Json>{
 let ticket=text(p,"stage_ticket");
 let declared=match get(p,"bytes"){Num(n)=>n.parse::<u64>().map_err(|_| "Invalid snapshot size".to_string())?,_=>return Err("Missing snapshot size".into())};
 let live=take_parked(&ticket)?;
 if live.bytes.len() as u64!=declared||declared>crate::archive::project_budget(){restore_taken(&ticket,live);return Err("Saved payload size differs from its pinned metadata".into());}
 match deliver_remote(get(p,"connection"),&text(p,"target"),&text(p,"mime"),&live.bytes,phase){
  Ok(())=>{drop(live);finish_held(st,p,"Project snapshot saved to WebDAV and exact bytes verified")}
  Err(error)=>{restore_taken(&ticket,live);Err(error)}
 }
}
fn complete_native_resident(st:&mut Json,p:&Json,phase:&str)->Result<Json>{
 let ticket=text(p,"stage_ticket");
 let declared=match get(p,"bytes"){Num(n)=>n.parse::<u64>().map_err(|_| "Invalid snapshot size".to_string())?,_=>return Err("Missing snapshot size".into())};
 let live=take_parked(&ticket)?;
 if live.bytes.len() as u64!=declared{restore_taken(&ticket,live);return Err("Saved payload size differs from its pinned metadata".into());}
 let tree=text(p,"tree");let name=text(p,"target");
 let outcome=(||->Result<()>{
  match phase{
   "write"=>commit_native_archive(Path::new(&tree),&name,&live.bytes),
   "verify"=>readback_native(Path::new(&tree),&name,&live.bytes),
   "probe"=>match readback_native(Path::new(&tree),&name,&live.bytes){Ok(())=>Ok(()),Err(error) if error.contains("not found")=>commit_native_archive(Path::new(&tree),&name,&live.bytes),Err(error)=>Err(error)},
   _=>Err("Invalid pending transfer phase".into()),
  }
 })();
 match outcome{
  Ok(())=>{drop(live);finish_held(st,p,"Project snapshot saved to the selected device folder and exact bytes verified")}
  Err(error)=>{restore_taken(&ticket,live);Err(error)}
 }
}
fn readback_native(dir:&Path,name:&str,bytes:&[u8])->Result<()>{
 single_snapshot_name(name)?;
 let parent=open_directory_chain(dir)?;
 let mut file=match crate::host_fs::open_at(&parent,name.as_bytes(),read_snapshot_flags()){
  Ok(file)=>file,
  Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return Err("Project document was not found".into()),
  Err(error)=>return Err(error.to_string()),
 };
 readback_matches(&mut file,bytes)
}
fn try_native_project_save(st:&mut Json)->Result<Option<Json>>{
 let prepare=get(st,"project_prepare");
 if !boolean(prepare,"phone"){return Ok(None);}
 let tree=text(prepare,"tree");
 if tree.starts_with("content://")||!native_folder(&tree){return Ok(None);}
 let root=text(st,"approval_root");
 if root.is_empty()||!Path::new(&root).is_dir(){return Ok(None);}
 let ticket=text(prepare,"ticket");
 let name=format!("RLLM__Project-Snapshot-{ticket}.zip");
 let bytes=match crate::archive::archive(Path::new(&root)){Ok((bytes,_,_))=>bytes,Err(error)=>{clear_prepare(st);return Err(error);}};
 if let Err(error)=commit_native_archive(Path::new(&tree),&name,&bytes){clear_prepare(st);return Err(error);}
 clear_prepare(st);put(st,"notice",s("Project snapshot saved to the selected device folder and exact bytes verified"));Ok(Some(Null))
}
pub(super) fn artifact_start(st:&mut Json,source:&str)->Result<Json>{
 let parts=relative_parts(source)?;let basename=parts.last().ok_or("Choose a project file")?;
 if basename.len()>160 || basename.chars().any(|c|c.is_control()||"%:\\".contains(c)){return Err("Source filename must be at most 160 bytes without control, percent, colon or backslash characters".into());}
 let mut effect=destination(st,boolean(get(st,"drive"),"phone_default"),false)?;let mut prepare=get(st,"project_prepare").clone();
 put(&mut prepare,"artifact",Bool(true));put(&mut prepare,"source",s(source));put(&mut prepare,"name",s(&format!("RLLM__Artifact-{}__{}",now(),basename)));put(&mut prepare,"mime",s("application/octet-stream"));put(st,"project_prepare",prepare);
 #[cfg(not(target_os="android"))]
 if Path::new(&text(st,"approval_root")).is_dir(){return desktop_artifact(st,source);}
 put(&mut effect,"kind",s("artifact_file"));put(&mut effect,"path",s(source));put(&mut effect,"prepare",get(st,"project_prepare").clone());put(st,"dialog",Null);put(st,"notice",s("Reading a bounded immutable file snapshot for the selected destination…"));Ok(effect)
}
#[cfg(not(target_os="android"))]
fn desktop_artifact(st:&mut Json,source:&str)->Result<Json>{
 let root=text(st,"approval_root");
 let parts=relative_parts(source)?;
 let bytes=match crate::archive::file_snapshot(Path::new(&root),&parts){Ok(bytes)=>bytes,Err(error)=>{clear_prepare(st);return Err(error);}};
 let prepare=get(st,"project_prepare").clone();
 let tree=text(&prepare,"tree");
 if boolean(&prepare,"phone")&&native_folder(&tree)&&!tree.starts_with("content://"){
  let name=text(&prepare,"name");
  return match commit_native_archive(Path::new(&tree),&name,&bytes){
   Ok(())=>{clear_prepare(st);put(st,"dialog",Null);put(st,"notice",s("Project file snapshot saved to the selected device folder and exact bytes verified"));Ok(Null)}
   Err(error)=>{clear_prepare(st);Err(error)}
  };
 }
 if bytes.len()<=INLINE_SNAPSHOT_BYTES{
  let input=obj(vec![("ticket",get(&prepare,"ticket").clone()),("archive",s(&network::b64(&bytes)))]);
  return built(st,&input,true);
 }
 let prepared=record(&prepare,bytes.len())?;
 return match deliver_remote(get(&prepared,"connection"),&text(&prepared,"target"),&text(&prepared,"mime"),&bytes,"write"){
  Ok(())=>{clear_prepare(st);put(st,"dialog",Null);put(st,"notice",s("Project file snapshot saved to WebDAV and exact bytes verified"));Ok(Null)}
  Err(error)=>{clear_prepare(st);Err(error)}
 };
}
fn relative_parts(source:&str)->Result<Vec<String>>{
 if source.is_empty()||source.len()>1024||source.contains('\0')||source.contains('\\')||source.starts_with('/') {return Err("Choose a relative project file path".into());}
 let parts:Vec<String>=source.split('/').map(str::to_string).collect();if parts.iter().any(|p|p.is_empty()||p=="."||p=="..") {return Err("Project path cannot contain empty or dot segments".into());}Ok(parts)
}
pub(super) fn artifact_failure(st:&mut Json,inputs:&Json)->Json{
 let p=get(st,"project_prepare");if p==&Null||text(p,"ticket")!=text(inputs,"ticket"){return Null;}
 put(st,"project_prepare",Null);put(st,"busy",Bool(false));put(st,"notice",s("Project file snapshot could not be read; no destination bytes were written. Check the relative file path, file type and size, then retry."));Null
}
pub(super) fn file_snapshot(v:&Json)->Result<Json>{
 let parts=relative_parts(&field(v,"path")?)?;
 let bytes=crate::archive::file_snapshot(Path::new(field(v,"root")?),&parts)?;
 Ok(obj(vec![("archive",s(&network::b64(&bytes))),("bytes",Num(bytes.len().to_string()))]))
}
fn record(prepare:&Json,size:usize)->Result<Json>{
 if text(prepare,"ticket").is_empty(){return Err("Invalid snapshot size or identity".into());}
 if size as u64>crate::archive::project_budget(){return Err("Project ZIP exceeds the memory budget".into());}
 let phone=boolean(prepare,"phone");let connection=get(prepare,"connection").clone();let artifact=boolean(prepare,"artifact");
 let name=if artifact{text(prepare,"name")}else{format!("RLLM__Project-Snapshot-{}.zip",text(prepare,"ticket"))};
 let target=if phone{name.clone()}else{format!("{}{}",drive_root(&obj(vec![("drive",connection.clone())]))?,network::encoded(&name))};
 let mime=if artifact{payload_mime(prepare)?}else{"application/zip".into()};
 Ok(obj(vec![("mime",s(&mime)),("source",get(prepare,"source").clone()),("phone",Bool(phone)),("tree",get(prepare,"tree").clone()),("connection",connection),("target",s(&target)),("archive",Null),("stage_ticket",get(prepare,"ticket").clone()),("bytes",Num(size.to_string())),("phase",s("ready"))]))
}
fn stream_record(prepare:&Json,size:usize)->Result<Json>{
 let budget=crate::archive::project_budget();let artifact=boolean(prepare,"artifact");
 let cap=if artifact{budget.min(256*1024*1024)}else{budget};
 if size as u64>cap{
  if artifact&&size as u64>256*1024*1024{return Err("Chunked snapshots require a regular artifact up to 256 MiB".into());}
  return Err("Project ZIP exceeds the memory budget".into());
 }
 let mut p=record(prepare,0)?;put(&mut p,"bytes",Num(size.to_string()));put(&mut p,"format",Num("2".into()));Ok(p)
}
pub(super) fn chunks(v:&Json)->Result<Json>{if field(v,"action").ok()==Some("parked"){return deliver_parked(v);}transfer::call(v)}
pub(super) fn staging(v:&Json)->Result<Json>{let size=field(v,"bytes")?.parse::<usize>().map_err(|_|"Invalid snapshot size")?;record(get(v,"prepare"),size)}
pub(super) fn built(st:&mut Json,inputs:&Json,artifact:bool)->Result<Json>{
 let prepare=get(st,"project_prepare");if prepare==&Null||boolean(prepare,"artifact")!=artifact||text(prepare,"ticket")!=text(inputs,"ticket"){return Ok(Null);}
 let mut p;
 if boolean(inputs,"external") {
  let supplied=get(inputs,"record");let size=match get(supplied,"bytes"){Num(n)=>n.parse::<usize>().map_err(|_|"Invalid snapshot size")?,_=>return Err("Missing snapshot size".into())};
  p=if get(supplied,"format")==&Num("2".into()){stream_record(prepare,size)?}else{record(prepare,size)?};if &p!=supplied{return Err("Encrypted snapshot metadata differs from the preparation".into());}
  if !artifact{
   let encoded=present_archive(inputs)?;
   let body=payload_bytes(&Null,encoded)?;
   project_zip(&body.bytes)?;
   if body.bytes.len()!=size{return Err("Saved payload size differs from its pinned metadata".into());}
  }
  retire_workspace_snapshot(st,&text(prepare,"source"));
 }else{
  let encoded=present_archive(inputs)?;let mut bytes=payload_bytes(&Null,encoded)?;
  if !artifact{project_zip(&bytes.bytes)?;}
  if bytes.bytes.len()<=INLINE_SNAPSHOT_BYTES{p=record(prepare,bytes.bytes.len())?;put(&mut p,"stage_ticket",Null);put(&mut p,"archive",s(encoded));}
  else{
   p=stream_record(prepare,bytes.bytes.len())?;let ticket=text(&p,"stage_ticket");
   write_spool(&ticket,&bytes.bytes)?;
   if let Err(error)=remember_parked(&ticket,&mut bytes){retire_spool(&ticket);return Err(error);}
   put(&mut p,"resident",Bool(true));
   retire_workspace_snapshot(st,&text(prepare,"source"));
  }
 }
 let parked=!text(&p,"stage_ticket").is_empty()&&get(&p,"format")==&Num("2".into())&&!boolean(inputs,"external");
 let mut next=st.clone();put(&mut next,"project_transfer",p);put(&mut next,"project_prepare",Null);
 if next.string().len()>6*1024*1024-4096{
  if parked{unpark_transfer(get(&next,"project_transfer"));}
  return Err("Encrypted history has insufficient room for this pending record; original files and staged bytes remain unchanged".into());
 }
 let requested=request(&mut next,"write");
 if requested.is_err()&&parked{unpark_transfer(get(&next,"project_transfer"));}
 let e=requested?;*st=next;Ok(e)
}
fn payload_mime(p:&Json)->Result<String>{let value=text(p,"mime");if value.is_empty(){return Ok("application/zip".into());}if ["application/zip","application/octet-stream","image/png","image/jpeg","audio/wav","audio/ogg","audio/mpeg","audio/mp4","video/mp4","application/pdf","model/gltf-binary"].contains(&value.as_str()){Ok(value)}else{Err("Unsupported snapshot content type".into())}}
fn payload_bytes(p:&Json,encoded:&str)->Result<ChargedBytes> {
 let encoded_len=u64::try_from(encoded.len()).map_err(|_| "Pending payload exceeds the memory budget")?;
 let decoded_estimate=encoded_len.saturating_mul(3)/4;
 let mut hold=admit_extra(encoded_len.checked_add(decoded_estimate).ok_or("Pending payload exceeds the memory budget")?)?;
 let bytes=network::unbase64(encoded)?;
 let decoded_len=u64::try_from(bytes.len()).map_err(|_| "Pending payload exceeds the memory budget")?;
 hold.resize(encoded_len.checked_add(decoded_len).ok_or("Pending payload exceeds the memory budget")?)?;
 let limit=crate::archive::project_budget();
 if decoded_len>limit{return Err("Pending payload exceeds the memory budget".into());}
 if !text(p,"stage_ticket").is_empty() && get(p,"bytes")!=&Num(bytes.len().to_string()){return Err("Saved payload size differs from its pinned metadata".into());}
 Ok(ChargedBytes{bytes,hold,plain:decoded_len})
}
static PARKED:std::sync::Mutex<std::collections::BTreeMap<String,Vec<u8>>>=std::sync::Mutex::new(std::collections::BTreeMap::new());
fn parked()->&'static std::sync::Mutex<std::collections::BTreeMap<String,Vec<u8>>>{
   {&PARKED}
}
fn unpark_transfer(p:&Json){let ticket=text(p,"stage_ticket");if ticket.is_empty(){return;}if let Ok(mut slots)=parked().lock(){slots.remove(&ticket);}retire_spool(&ticket);}
fn remember_parked(ticket:&str,charged:&mut ChargedBytes)->Result<()>{
 if ticket.is_empty()||ticket.len()>128{return Err("Invalid snapshot size or identity".into());}
 let incoming=u64::try_from(charged.bytes.len()).map_err(|_| "Pending payload exceeds the memory budget".to_string())?;
 if incoming!=charged.plain{return Err("Saved payload size differs from its pinned metadata".into());}
 let budget=crate::archive::project_budget();
 if incoming>budget{return Err("Pending payload exceeds the memory budget".into());}
 let _gate=budget_gate();
 let mut slots=parked().lock().map_err(|_| "Pending payload service unavailable".to_string())?;
 if slots.len()>=2&&!slots.contains_key(ticket){return Err("Pending payload memory capacity is occupied; retry after active transfers stop".into());}
 let others=slots.iter().filter(|(key,_)|key.as_str()!=ticket).map(|(_,held)|held.len() as u64).try_fold(0u64,|sum,n|sum.checked_add(n)).ok_or("Pending payload exceeds the memory budget")?;
 let copied={let held=payloads().lock().map_err(|_| "Pending payload service unavailable".to_string())?;held.values().map(|item|item.bytes.len() as u64).try_fold(0u64,|sum,n|sum.checked_add(n)).ok_or("Pending payload exceeds the memory budget")?};
 let ledger=budget_ledger();
 let reserved_other=ledger.reserved.saturating_sub(charged.hold.bytes);
 let encoded_still=charged.hold.bytes.saturating_sub(charged.plain);
 let inflight=ledger.inflight;
 drop(ledger);
 let Some(total)=others.checked_add(incoming).and_then(|n|n.checked_add(copied)).and_then(|n|n.checked_add(reserved_other)).and_then(|n|n.checked_add(encoded_still)).and_then(|n|n.checked_add(inflight)) else{return Err("Pending payload exceeds the memory budget".into());};
 if total>budget{return Err("Pending payload memory capacity is occupied; retry after active transfers stop".into());}
 slots.insert(ticket.to_string(),std::mem::take(&mut charged.bytes));
 drop(slots);
 charged.release_plain_locked();
 Ok(())
}
fn park_project_bytes(ticket:&str,bytes:Vec<u8>,alongside:u64)->Result<()>{
 let incoming=u64::try_from(bytes.len()).map_err(|_| "Pending payload exceeds the memory budget".to_string())?;
 let hold=admit_extra(incoming.checked_add(alongside).ok_or("Pending payload exceeds the memory budget")?)?;
 let mut charged=ChargedBytes{bytes,hold,plain:incoming};
 write_spool(ticket,&charged.bytes)?;
 if let Err(error)=remember_parked(ticket,&mut charged){retire_spool(ticket);return Err(error);}
 Ok(())
}
fn parked_len(ticket:&str)->Result<u64>{
 if ticket.is_empty()||ticket.len()>128{return Err("Invalid snapshot size or identity".into());}
 let slots=parked().lock().map_err(|_| "Pending payload service unavailable".to_string())?;
 let bytes=slots.get(ticket).ok_or("Pending payload is not available for delivery")?;
 u64::try_from(bytes.len()).map_err(|_| "Pending payload exceeds addressable memory".to_string())
}
const DELIVER_CHUNK:usize=65536;
fn deliver_parked(v:&Json)->Result<Json>{
 if crate::execution::cancelled(){return Err("Project snapshot was cancelled; it was not reported as saved".into());}
 let ticket=field(v,"stage_ticket")?;
 let offset=match get(v,"offset"){Null=>0u64,Num(n)=>n.parse::<u64>().map_err(|_| "Invalid payload offset".to_string())?,_=>return Err("Invalid payload offset".into())};
 let slots=parked().lock().map_err(|_| "Pending payload service unavailable".to_string())?;
 let bytes=slots.get(ticket).ok_or("Pending payload is not available for delivery")?;
 let len=u64::try_from(bytes.len()).map_err(|_| "Pending payload exceeds addressable memory".to_string())?;
 if len>crate::archive::project_budget(){return Err("Pending payload exceeds the memory budget".into());}
 if offset>len{return Err("Pending payload offset is past the end".into());}
 let start=usize::try_from(offset).map_err(|_| "Pending payload offset is past the end".to_string())?;
 let remain=usize::try_from(len-offset).map_err(|_| "Pending payload offset overflow".to_string())?;
 let n=remain.min(DELIVER_CHUNK);
 let end=start.checked_add(n).ok_or("Pending payload offset overflow")?;
 let chunk=bytes[start..end].to_vec();
 drop(slots);
 let next=offset.checked_add(n as u64).ok_or("Pending payload offset overflow")?;
 Ok(obj(vec![("stage_ticket",s(ticket)),("offset",Num(offset.to_string())),("next",Num(next.to_string())),("bytes",Num(len.to_string())),("chunk",Num(DELIVER_CHUNK.to_string())),("data",s(&network::b64(&chunk))),("last",Bool(next==len))]))
}
fn parked_effect(p:&Json,purpose:&str)->Result<Json>{
 if !boolean(p,"resident"){return Ok(obj(vec![("kind",s("project_payload")),("record",p.clone()),("purpose",s(purpose))]));}
 let ticket=text(p,"stage_ticket");
 let declared=match get(p,"bytes"){Num(n)=>n.parse::<u64>().map_err(|_| "Invalid snapshot size".to_string())?,_=>return Err("Missing snapshot size".into())};
 let held=parked_len(&ticket)?;
 if held!=declared||held>crate::archive::project_budget(){return Err("Saved payload size differs from its pinned metadata".into());}
 let proof=deliver_parked(&obj(vec![("stage_ticket",s(&ticket)),("offset",Num("0".into()))]))?;
 if get(&proof,"bytes")!=&Num(held.to_string())||get(&proof,"data")==&Null{return Err("Pending payload is not available for delivery".into());}
 let steps=held.saturating_add(262143)/262144;
 let secs=steps.saturating_add(120).min(900);
 Ok(obj(vec![("kind",s("project_payload")),("record",p.clone()),("purpose",s(purpose)),("parked",Bool(true)),("chunk",get(&proof,"chunk").clone()),("bytes",Num(held.to_string())),("deadline_seconds",Num(secs.to_string()))]))
}
fn wire(p:&Json,phase:&str,encoded:&str,bytes:&[u8])->Result<Json> {
 if !["write","probe","verify"].contains(&phase){return Err("Invalid pending transfer phase".into());}
 let mime=payload_mime(p)?;
 if boolean(p,"phone") {return Ok(obj(vec![("kind",s("project_phone")),("mime",s(&mime)),("tree",get(p,"tree").clone()),("name",get(p,"target").clone()),("phase",s(phase)),("purpose",get(p,"purpose").clone()),("archive",if phase=="write" {s(encoded)} else {Null})]));}
 let c=get(p,"connection");let url=text(p,"target");let mut headers=vec![];let authorization=network::storage_authorization(c)?;
 if let Some((name,value))=&authorization{headers.push((name.as_str(),value.clone()));}
 let mut e=if phase=="write"{headers.push(("Content-Type",mime));headers.push(("If-None-Match","*".into()));network::wire_binary(&url,boolean(c,"plain"),&bytes,headers)?}else{network::wire(&url,boolean(c,"plain"),"GET","",headers)?};
 network::tls_identity(&mut e,&text(c,"tls_name"))?;
 put(&mut e,"purpose",get(p,"purpose").clone());put(&mut e,"limit",Num((5*1024*1024+65536).to_string()));Ok(e)
}
fn request(st:&mut Json,phase:&str)->Result<Json>{
 let mut p=get(st,"project_transfer").clone();if p==Null{return Err("No pending project snapshot".into());}
 if text(&p,"phase")=="partial"{
  let reason=text(&p,"partial_reason");
  let reason=if reason.is_empty(){"parked bytes were not retained across restart".to_string()}else{reason};
  return Err(format!("Pending snapshot is partial: {reason}. It was not reported as saved"));
 }
 if text(&p,"phase")=="clearing" {return clear_effect(&p);}
 let purpose=format!("{PREFIX}{}-{}",now(),SERIAL.fetch_add(1,std::sync::atomic::Ordering::Relaxed));put(&mut p,"purpose",s(&purpose));put(&mut p,"phase",s(phase));
 let tree=text(&p,"tree");
 if boolean(&p,"phone")&&native_folder(&tree)&&text(&p,"stage_ticket").is_empty(){
  workspace::check_tool(st,"phone_write")?;
  device_destination(st,&tree)?;
  let encoded=text(&p,"archive");
  let data=if phase=="write"{Some(payload_bytes(&p,&encoded)?)}else{None};
  let response=crate::archive::deliver_native(Path::new(&tree),&text(&p,"target"),data.as_ref().map(|item|item.bytes.as_slice()));
  put(st,"project_transfer",p);
  return match response {
   Ok(actual)=>result(st,"project_phone_result",&obj(vec![
    ("purpose",s(&purpose)),("found",Bool(actual.is_some())),
    ("data",actual.map_or(Null,|bytes|s(&network::b64(&bytes)))),
   ])),
   Err(error)=>{interrupt(st);put(st,"busy",Bool(false));put(st,"notice",s(&error));Ok(Null)}
  };
 }
 let e=if text(&p,"stage_ticket").is_empty(){let encoded=text(&p,"archive");let bytes=payload_bytes(&p,&encoded)?;wire(&p,phase,&encoded,&bytes.bytes)?}else if boolean(&p,"resident")&&boolean(&p,"phone")&&native_folder(&text(&p,"tree"))&&!text(&p,"tree").starts_with("content://"){return complete_native_resident(st,&p,phase);}else if boolean(&p,"resident")&&!boolean(&p,"phone"){return complete_remote_resident(st,&p,phase);}else{parked_effect(&p,&purpose)?};
 put(st,"project_transfer",p);put(st,"busy",Bool(true));put(st,"notice",s("Snapshot pending destination verification"));Ok(e)
}
struct Payload {record:Json,bytes:Vec<u8>}
static PAYLOADS:std::sync::Mutex<std::collections::BTreeMap<u64,Payload>>=std::sync::Mutex::new(std::collections::BTreeMap::new());
static RECEIPTS:std::sync::Mutex<std::collections::BTreeMap<u64,Json>>=std::sync::Mutex::new(std::collections::BTreeMap::new());
fn receipts()->&'static std::sync::Mutex<std::collections::BTreeMap<u64,Json>>{
   {&RECEIPTS}
}
static SERIAL:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);
fn payloads()->&'static std::sync::Mutex<std::collections::BTreeMap<u64,Payload>>{
   {&PAYLOADS}
}
pub(super) fn payload(v:&Json)->Result<Json>{
 let p=get(v,"record");let stored=get(v,"stored");
 if text(p,"stage_ticket").is_empty()||text(p,"purpose").is_empty(){return Err("Pending snapshot identity is missing".into());}
 for field in ["stage_ticket","bytes","phone","tree","connection","target","mime","source"] {if get(p,field)!=get(stored,field){return Err(format!("Saved snapshot {field} differs from the pinned transfer"));}}
 if get(v,"archive")==&Null{
  if parked_len(&text(p,"stage_ticket")).is_ok(){
   let mut pull=obj(vec![("stage_ticket",get(p,"stage_ticket").clone())]);
   if get(v,"offset")!=&Null{put(&mut pull,"offset",get(v,"offset").clone());}
   return deliver_parked(&pull);
  }
  return Err("Pending payload bytes are missing".into());
 }
 let encoded=match get(v,"archive"){Str(value)=>value.clone(),_=>return Err("Pending payload bytes are missing".into())};
 let mut charged=payload_bytes(p,&encoded)?;
 let wire_extra=if boolean(p,"phone"){0}else{base64_chars(charged.bytes.len().saturating_add(1024))?};
 let _wire=admit_extra(wire_extra)?;
 let mut e=wire(p,&text(p,"phase"),&encoded,&charged.bytes)?;
 let id=(||->Result<u64>{
  let _gate=budget_gate();
  let mut slots=payloads().lock().map_err(|_|"Pending payload service unavailable")?;
  if slots.len()>=2{return Err("Pending payload memory capacity is occupied; retry after active transfers stop".into());}
  let id=SERIAL.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
  slots.insert(id,Payload{record:p.clone(),bytes:std::mem::take(&mut charged.bytes)});
  drop(slots);
  charged.release_plain_locked();
  Ok(id)
 })()?;
 put(&mut e,"snapshot_handle",Num(id.to_string()));put(&mut e,"stage_ticket",get(p,"stage_ticket").clone());Ok(e)
}
fn handle(v:&Json)->Result<u64>{match get(v,"handle"){Num(n)=>n.parse().map_err(|_|"Invalid payload handle".into()),_=>Err("Missing payload handle".into())}}
pub(super) fn close(v:&Json)->Result<Json>{let id=handle(v)?;payloads().lock().map_err(|_|"Pending payload service unavailable")?.remove(&id);Ok(Null)}
fn device_readback_bytes(v:&Json)->Result<ChargedBytes>{
 let encoded=match get(v,"data"){Str(value)=>value.as_str(),_=>return Err("Device readback is missing payload bytes; snapshot retained".into())};
 payload_bytes(&Null,encoded)
}
pub(super) fn readback(v:&Json)->Result<Json>{
 let id=handle(v)?;
 let phone={let slots=payloads().lock().map_err(|_|"Pending payload service unavailable")?;boolean(&slots.get(&id).ok_or("Pending payload handle expired")?.record,"phone")};
 let device=if phone{
  if get(v,"found")==&Bool(false){None}
  else if get(v,"found")!=&Bool(true){return Err("Missing device lookup result".into());}
  else {Some(device_readback_bytes(v)?)}
 }else{None};
 let network=if phone{None}else{
  let encoded=match get(v,"data"){Str(value)=>value.clone(),_=>return Err("Project readback is missing response bytes; snapshot retained".into())};
  if encoded.len()>8*1024*1024{return Err("Readback exceeds transfer bound".into());}
  let raw=network::unbase64(&encoded)?;
  Some(network::decoded_optional_bytes(&raw)?)
 };
 let (saved_record,saved_bytes)={
  let _gate=budget_gate();
  let mut slots=payloads().lock().map_err(|_|"Pending payload service unavailable")?;
  let saved=slots.remove(&id).ok_or("Pending payload handle expired")?;
  let charged=u64::try_from(saved.bytes.len()).map_err(|_| "Pending payload exceeds the memory budget".to_string())?;
  {
   let mut ledger=budget_ledger();
   match ledger.inflight.checked_add(charged){
    Some(next)=>{ledger.inflight=next;}
    None=>{drop(ledger);slots.insert(id,saved);return Err("Pending payload exceeds the memory budget".into());}
   }
  }
  (saved.record,LiveBytes{bytes:saved.bytes,charged})
 };
 let p=&saved_record;
 let mut out=obj(vec![("purpose",get(p,"purpose").clone()),("stage_ticket",get(p,"stage_ticket").clone()),("phase",get(p,"phase").clone())]);
 if phone {
  if let Some(actual)=device {put(&mut out,"found",Bool(true));put(&mut out,"verified",Bool(actual.bytes==saved_bytes.bytes));}
  else {put(&mut out,"found",Bool(false));}
 }else{
  let (status,body)=network.ok_or("Project readback is missing response bytes; snapshot retained")?;
  put(&mut out,"status",Num(status.to_string()));put(&mut out,"verified",Bool(body==saved_bytes.bytes));
 }
 make_receipt(p,out)
}
fn make_receipt(p:&Json,out:Json)->Result<Json>{
 let receipt=SERIAL.fetch_add(1,std::sync::atomic::Ordering::Relaxed);let mut entries=receipts().lock().map_err(|_|"Readback receipts unavailable")?;
 while entries.len()>=8{if let Some(old)=entries.keys().next().copied(){entries.remove(&old);}}entries.insert(receipt,out);
 Ok(obj(vec![("purpose",get(p,"purpose").clone()),("stage_ticket",get(p,"stage_ticket").clone()),("receipt",Num(receipt.to_string()))]))
}

fn checked_receipt(p:&Json,inputs:&Json)->Result<Json>{
 let id=match get(inputs,"receipt"){Num(n)=>n.parse::<u64>().map_err(|_|"Invalid readback receipt")?,_=>return Err("Missing Rust readback receipt".into())};
 let mut entries=receipts().lock().map_err(|_|"Readback receipts unavailable")?;let value=entries.get(&id).ok_or("Readback receipt was already consumed or expired")?;
 for field in ["purpose","stage_ticket","phase"]{if get(value,field)!=get(p,field){return Err("Readback receipt belongs to a different transfer".into());}}
 Ok(entries.remove(&id).unwrap())
}
fn clear_effect(p:&Json)->Result<Json>{Ok(obj(vec![("kind",s("project_clear")),("ticket",get(p,"stage_ticket").clone()),("purpose",get(p,"purpose").clone())]))}
fn finish(st:&mut Json,mut p:Json,notice:&str)->Result<Json>{
 unpark_transfer(&p);
 if text(&p,"stage_ticket").is_empty(){put(st,"project_transfer",Null);put(st,"busy",Bool(false));if ["project_transfer","project_transfer_discard_review"].contains(&text(st,"dialog").as_str()){put(st,"dialog",Null);}put(st,"notice",s(notice));return Ok(Null);}
 put(&mut p,"phase",s("clearing"));put(&mut p,"purpose",s(&format!("{PREFIX}{}-{}",now(),SERIAL.fetch_add(1,std::sync::atomic::Ordering::Relaxed))));put(&mut p,"completion",s(notice));
 let e=clear_effect(&p)?;put(st,"project_transfer",p);put(st,"busy",Bool(false));put(st,"notice",s("Finalizing encrypted pending storage"));Ok(e)
}
pub(super) fn stage_event(st:&mut Json,action:&str,inputs:&Json)->Result<Json>{
 let p=get(st,"project_transfer").clone();
 if action!="project_cleared"||p==Null||text(&p,"phase")!="clearing"||text(&p,"purpose")!=text(inputs,"purpose")||text(&p,"stage_ticket")!=text(inputs,"ticket"){return Ok(Null);}
 put(st,"notice",get(&p,"completion").clone());put(st,"project_transfer",Null);if ["project_transfer","project_transfer_discard_review"].contains(&text(st,"dialog").as_str()){put(st,"dialog",Null);}Ok(Null)
}
pub(super) fn recover(st:&mut Json,inputs:&Json){
 let current=get(st,"project_transfer").clone();let recovered=get(inputs,"project_record");
 if !text(&current,"stage_ticket").is_empty()&&text(inputs,"project_cleared_ticket")==text(&current,"stage_ticket")&&text(&current,"phase")=="clearing" {put(st,"notice",get(&current,"completion").clone());put(st,"project_transfer",Null);return;}
 if recovered!=&Null&&!text(recovered,"stage_ticket").is_empty() {
  if current==Null {
   let mut p=recovered.clone();put(&mut p,"purpose",Null);
   if boolean(&p,"resident"){
    let declared=match get(&p,"bytes"){Num(n)=>n.parse::<u64>().unwrap_or(0),_=>0};
    match reload_spool(&text(&p,"stage_ticket"),declared){
     Ok(())=>{put(&mut p,"phase",s("interrupted"));put(st,"notice",s("Recovered encrypted pending snapshot; verify or retry the original destination"));}
     Err(error)=>{put(&mut p,"phase",s("partial"));put(&mut p,"resident",Bool(false));put(&mut p,"partial_reason",s(&error));put(st,"notice",s(&format!("Recovered pending snapshot is partial: {error}")));}
    }
   }else{put(&mut p,"phase",s("interrupted"));put(st,"notice",s("Recovered encrypted pending snapshot; verify or retry the original destination"));}
   put(st,"project_transfer",p);
  }
  else if text(&current,"stage_ticket")!=text(recovered,"stage_ticket"){put(st,"notice",s("A different encrypted pending snapshot is preserved; current transfer was not replaced"));}
 }
 if !text(inputs,"project_error").is_empty(){put(st,"notice",s("Encrypted pending snapshot could not be opened; its bytes are preserved. Other chat and project operations remain available."));}
}
pub(super) fn event(st:&mut Json,action:&str)->Result<Json>{
 if action=="project_transfer_discard"{if text(st,"dialog")!="project_transfer_discard_review"{return Err("Review the pending snapshot before discarding it".into());}return finish(st,get(st,"project_transfer").clone(),"Pending snapshot discarded; project and remote files unchanged");}
 if action=="project_transfer_discard_review"{put(st,"dialog",s(action));return Ok(Null);}
 if action=="project_transfer_retry"{return request(st,"probe");}
 if action=="project_transfer_verify"{return request(st,"verify");}
 put(st,"dialog",s("project_transfer"));Ok(Null)
}
pub(super) fn modal(st:&Json)->Json{if text(st,"dialog")=="project_transfer_discard_review"{return super::modal("Discard pending project snapshot?",vec![field_ui("warning","Scope","This discards only the encrypted pending transfer. Project files and any partial or complete remote file remain unchanged.","readonly")],vec![button("Discard pending snapshot","project_transfer_discard")]);}let p=get(st,"project_transfer");super::modal("Pending project snapshot",vec![field_ui("destination","Original destination",&if boolean(p,"phone") {format!("{} · {}",text(p,"tree"),text(p,"target"))} else {endpoint_summary(&text(p,"target"))},"readonly"),field_ui("phase","Transfer state",&text(p,"phase"),"readonly"),field_ui("note","Recovery","The original encrypted archive and destination are retained until exact readback succeeds. Retry checks existing bytes first. A differing existing file is never overwritten; resolve it explicitly before retrying. No device fallback is reported as a remote save.","readonly")],vec![button("Verify existing snapshot","project_transfer_verify"),button("Retry pending snapshot","project_transfer_retry"),button("Discard pending snapshot","project_transfer_discard_review")])}
pub(super) fn result(st:&mut Json,action:&str,inputs:&Json)->Result<Json>{
 let p=get(st,"project_transfer").clone();if p==Null||text(&p,"purpose").is_empty()||text(&p,"purpose")!=text(inputs,"purpose"){return Ok(Null);}
 if text(&p,"phase")=="clearing"{if action=="failure"{put(st,"notice",s("Pending storage cleanup was interrupted; retry finalization from its review screen"));}return Ok(Null);}
 put(st,"busy",Bool(false));
 let result=(||->Result<Json>{
  if action=="failure"{return Err("Project transfer interrupted; original archive and destination retained".into());}
  if boolean(&p,"phone") {
   if action!="project_phone_result" {return Err("Unexpected response for device project transfer".into());}
  } else if action!="network_result" {
   return Err("Unexpected response for network project transfer".into());
  }
  let external=!text(&p,"stage_ticket").is_empty();
  if external&&text(inputs,"stage_ticket")!=text(&p,"stage_ticket"){return Err("Readback does not identify the saved snapshot".into());}
  let receipt;if external{receipt=checked_receipt(&p,inputs)?;}else{receipt=Null;}
  let inputs=if external{&receipt}else{inputs};
  let expected=if external{None}else{Some(payload_bytes(&p,&text(&p,"archive"))?)};
  if text(inputs,"data").len()>8*1024*1024{return Err("Project readback exceeds transfer limit".into());}
  if boolean(&p,"phone") {
   let phase=text(&p,"phase");if !["write","probe","verify"].contains(&phase.as_str()){return Err("No active device transfer matches this response".into());}
   if get(inputs,"found")==&Bool(false) {if phase=="probe" {return request(st,"write");}return Err("Project document was not found; snapshot remains pending".into());}
   if get(inputs,"found")!=&Bool(true){return Err("Device transfer response is missing an explicit lookup result; snapshot retained".into());}
   let matches=if external{get(inputs,"verified")==&Bool(true)}else{let actual=device_readback_bytes(inputs)?;actual.bytes.as_slice()==expected.as_ref().map(|item|item.bytes.as_slice()).unwrap_or(b"")};if !matches {return Err("Device project readback differs; original snapshot retained without overwriting the document".into());}
   return finish(st,p.clone(),"Project snapshot saved to the selected device folder and exact bytes verified");
  }
  let (status,matches)=if external {let status=match get(inputs,"status"){Num(n)=>n.parse::<u16>().map_err(|_|"Invalid readback HTTP status")?,_=>return Err("Missing readback HTTP status".into())};(status,get(inputs,"verified")==&Bool(true))}else{let encoded=match get(inputs,"data"){Str(value)=>value.as_str(),_=>return Err("Project readback is missing response bytes; snapshot retained".into())};let raw=network::unbase64(encoded)?;let(status,body)=network::decoded_optional_bytes(&raw)?;(status,body==expected.as_ref().map(|item|item.bytes.clone()).unwrap_or_default())};
  match text(&p,"phase").as_str(){
   "write"=>{if status!=201&&status!=204{return Err(format!("Project create returned HTTP {status}; snapshot remains pending"));}request(st,"verify")},
   "probe" if status==404=>request(st,"write"),
   "probe"|"verify"=>{if status!=200||!matches{return Err("Project readback differs from the saved snapshot; pending bytes retained".into());}finish(st,p.clone(),"Project snapshot saved to WebDAV and exact bytes verified")},
   _=>Err("No active project transfer matches this response".into())
  }
 })();match result{Ok(e)=>Ok(e),Err(e)=>{interrupt(st);put(st,"notice",s(&e));Ok(Null)}}
}


