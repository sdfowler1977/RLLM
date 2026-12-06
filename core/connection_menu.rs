//! Shared connection navigation for the desktop and Android UI documents.
use super::*;

pub(super) struct OAuthProvider { pub label:&'static str, pub event:&'static str }
pub(super) const OAUTH_PROVIDERS:&[OAuthProvider]=&[
    OAuthProvider{label:"Grok Build",event:"oauth_grok"},
];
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
        "connection_current"=>menu("Current connection",vec![button("Edit","profile_edit"),button("Authorization","oauth_settings"),button("Model list","connection_test"),button("Details","configuration")]),
        "connection_tools"=>{let mut buttons=vec![button("Export configuration","configuration_export"),button("Check AICore device status","aicore_check")];if !cfg!(target_os="android"){buttons.push(button("Export connections","connections_export"));buttons.push(button("Import connections","connections_import"));}menu("Connection tools",buttons)},
        "profile_new"=>menu("Add a new LLM",vec![button("Configure","connection_configure"),button("OAuth","connection_oauth"),button("Built-in","connection_builtin")]),
        "connection_oauth"=>menu("OAuth",OAUTH_PROVIDERS.iter().map(|p|button(p.label,p.event)).collect()),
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
    let current=text(p,"model").to_string();
    let synthetic=current=="grok-4.7" && !array(p,"model_choices").iter().any(|id|id.text().ok()==Some(current.as_str()));
    let ids=crate::provider::model_ids(p,body)?;
    let replace=crate::provider::model_sentinel(&current) || crate::provider::mini_model(&current) || synthetic || !ids.contains(&current);
    put(p,"model_choices",Arr(ids.iter().map(|id|s(id)).collect()));
    if replace {
        if let Some(model)=crate::provider::live_default(p).map(str::to_string){put(p,"model",s(&model));}
        else if current=="grok-4.7" && !ids.contains(&current){put(p,"model",s("grok-build"));}
    }
    crate::provider::migrate_xai(p);
    put(st,"model_list_default",Null);put(st,"profiles",Arr(list));
    open_model_editor(st,index);Ok(())
}
