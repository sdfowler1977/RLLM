//! Shared connection navigation for the desktop and Android UI documents.
use super::*;

fn add_connection() -> Json {
    let mut buttons = vec![button("Configure","connection_configure")];
    if oauth::grok_client().is_some() {
        buttons.push(button("OAuth","connection_oauth"));
    }
    buttons.push(button("Built-in","connection_builtin"));
    menu("Add a new LLM",buttons)
}
// Only installed, system-managed providers belong here. Bundled runtimes can
// join this table when implemented, without entering the configurable API list.
const BUILT_INS:&[(&str,&str)]=&[("AICore / Gemini Nano","builtin:aicore")];

pub(super) fn modal_for(st:&Json)->Json {
    match text(st,"dialog").as_str(){
        "connections"=>menu("LLM connections",vec![button("Choose or add an LLM","connection_choose"),button("Current connection","connection_current"),button("Tools","connection_tools")]),
        "connection_choose"=>{
            let mut value=model_picker(st);let mut buttons=array(&value,"buttons");
            let add=buttons.remove(0);
            buttons.retain(|b|text(b,"event")!="chat_actions");
            let at=buttons.iter().position(|b|text(b,"event")=="profile_delete_list").unwrap_or(buttons.len());
            buttons.insert(at,add);put(&mut value,"buttons",Arr(buttons));
            put(&mut value,"title",s("Choose or add an LLM"));put(&mut value,"presentation",s("pills"));value
        },
        "connection_current"=>{
            let mut buttons=vec![button("Edit","profile_edit")];
            let profiles=array(st,"profiles");
            let profile=harness::route(st,"primary").ok().and_then(|index|profiles.get(index));
            if oauth::grok_client().is_some() || profile.is_some_and(|p| !text(get(p,"oauth"),"client_id").is_empty()) {
                buttons.push(button("Authorization","oauth_settings"));
            }
            buttons.extend([button("Model list","connection_test"),button("Details","configuration")]);
            menu("Current connection",buttons)
        },
        "connection_tools"=>{let mut buttons=vec![button("Export configuration","configuration_export"),button("Check AICore device status","aicore_check")];if cfg!(target_os="android"){buttons.push(button("On-device phone control","direct_ui_settings"));buttons.push(button("Pair this phone","phone_pairing_manual"));}else{buttons.push(button("Export connections","connections_export"));buttons.push(button("Import connections","connections_import"));}menu("Connection tools",buttons)},
        "profile_new"=>add_connection(),
        "connection_oauth" if oauth::grok_client().is_some()=>menu("OAuth",vec![button("Grok","oauth_grok")]),
        "connection_oauth"=>add_connection(),
        "connection_builtin"=>menu("Built-in",BUILT_INS.iter().map(|(label,event)|button(label,event)).collect()),
        _=>Null,
    }
}
pub(super) fn open_model_editor(st:&mut Json,index:usize){
    let p=array(st,"profiles")[index].clone();
    put(st,"edit",p);put(st,"edit_index",Num(index.to_string()));
    put(st,"form_inputs",Null);put(st,"dialog",s("profile"));
}
pub(super) fn probe_at(st:&mut Json,index:usize,default:bool)->Result<Json>{
    let p=array(st,"profiles").get(index).cloned().ok_or("Connection not found")?;
    let mut effect=crate::provider::probe(&p)?;
    put(&mut effect,"connection_index",Num(index.to_string()));
    put(&mut effect,"model_list_default",Bool(default));
    put(st,"model_list_default",Bool(default));
    Ok(effect)
}
pub(super) fn resume_probe(st:&mut Json)->Json {
    let mut pending=array(st,"model_probe_queue");
    while !pending.is_empty(){
        let index=pending.remove(0).string().parse::<usize>().unwrap_or(usize::MAX);
        put(st,"model_probe_queue",Arr(pending.clone()));
        match probe_at(st,index,true){
            Ok(effect)=>return effect,
            Err(reason)=>{put(st,"notice",s(&reason));put(st,"notice_error",Bool(true));}
        }
    }
    Null
}
pub(super) fn receive_models(st:&mut Json,index:usize,_default:bool,body:&str)->Result<()> {
    let mut list=array(st,"profiles");let p=list.get_mut(index).ok_or("Connection not found")?;
    crate::provider::apply_models(p,body)?;
    crate::provider::migrate_xai(p);
    put(st,"model_list_default",Null);put(st,"profiles",Arr(list));
    open_model_editor(st,index);Ok(())
}
