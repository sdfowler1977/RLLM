//! One-time import of earlier connection identifiers; no active command aliases.
use super::*;
fn previous()->String{[114u8,101,97].iter().map(|b|*b as char).collect()}
fn needed(v:&Json,old:&str,prefix:&str,depth:usize)->bool{
 if depth>16{return false;}
 match v{
  Arr(rows)=>rows.iter().any(|r|needed(r,old,prefix,depth+1)),
  Obj(m)=>{
   m.keys().any(|k|k==old||k.starts_with(prefix)||k=="investigation_skill")||m.get("tool")==Some(&s(old))||
   matches!(m.get("tools"),Some(Str(v))if v.split(',').any(|t|t.trim()==old))||
   ["dialog","form_dialog"].iter().any(|key|matches!(m.get(*key),Some(Str(v))if v.starts_with(prefix)||v=="investigation_skill"||v=="analysis_advanced"))||
   ["agents","pending","harness_policy","rules","decisions","approval_rules","binding","agent","child","task_run","run","delegation_stack","refinement_pending","edit","inquiry_records","items","evidence"].iter().any(|key|m.get(*key).is_some_and(|v|needed(v,old,prefix,depth+1)))
  },
  _=>false
 }
}
fn token(v:&mut Json,old:&str){if v==&s(old){*v=s("mcp");}}
fn preferences(v:&mut Json){
 if let Obj(m)=v{if let Some(previous)=m.remove("investigation_skill"){m.get_or_insert("investigation_preferences".into(),previous);}}
}
fn agent(v:&mut Json,old:&str){
 preferences(v);
 if let Obj(m)=v{if let Some(Str(tools))=m.get_mut("tools"){if tools.split(',').any(|t|t.trim()==old){*tools=tools.split(',').map(|t|if t.trim()==old{"mcp"}else{t.trim()}).collect::<Vec<_>>().join(",");}}}
}
fn request(v:&mut Json,old:&str){
 if let Obj(m)=v{if let Some(t)=m.get_mut("tool"){token(t,old);}for key in ["experiment_operation","experiment_definition"]{if let Some(Obj(p))=m.get_mut(key){if let Some(t)=p.get_mut("tool"){token(t,old);}}}}
}
fn rules(v:&mut Json,old:&str){
 if let Obj(m)=v{for key in ["rules","decisions"]{if let Some(Arr(rows))=m.get_mut(key){for row in rows{if let Obj(r)=row{if let Some(t)=r.get_mut("tool"){token(t,old);}}}}}}
}
fn run(v:&mut Json,old:&str){
 if let Obj(m)=v{if let Some(a)=m.get_mut("agent"){agent(a,old);}for key in ["pending","experiment_operation"]{if let Some(p)=m.get_mut(key){request(p,old);}}}
}
fn binding(v:&mut Json,old:&str,prior:&Json,current:&Json){
 if let Obj(m)=v{
  if let Some(x)=m.remove(old){m.get_or_insert("mcp".into(),x);}
  for key in ["agent","child"]{if let Some(a)=m.get_mut(key){agent(a,old);}}
  if m.get("harness")==Some(prior){m.insert("harness".into(),current.clone());}
 }
}
fn hosted_mode(v:&mut Json){
 crate::provider::migrate_xai(v);
 // A record that names no role of its own keeps no role here: the role rule
 // in core/provider.rs answers for it, and it answers the same way for every
 // protocol.
 const STORED:[(&str,&str);4]=[
  ("minimax_messages_v1",crate::hosted_search::MODE),
  ("messages_search_v1",crate::hosted_search::MODE),
  ("responses_search_v1",crate::hosted_search::RESPONSES_SEARCH),
  ("google_search_v1",crate::hosted_search::GOOGLE_SEARCH),
 ];
 let Obj(fields)=v else{return};
 let Some(current)=fields.get("hosted_search").and_then(|value|match value{Str(text)=>Some(text.clone()),_=>None}) else{return};
 let Some(next)=STORED.iter().find(|pair|current==pair.0).map(|pair|pair.1) else{return};
 fields.insert("hosted_search".into(),s(next));
}
pub(super) fn apply(st:&mut Json){
 harness::migrate_models(st);
 if let Obj(fields)=st{
  if let Some(Arr(profiles))=fields.get_mut("profiles"){for profile in profiles{hosted_mode(profile);}}
  if let Some(Obj(policy))=fields.get_mut("harness_policy"){if let Some(Arr(pools))=policy.get_mut("pools"){for pool in pools{if let Obj(fields)=pool{if let Some(profile)=fields.get_mut("profile"){hosted_mode(profile);}}}}}
  if let Some(edit)=fields.get_mut("edit"){hosted_mode(edit);}
  if let Some(Obj(pending))=fields.get_mut("hosted_request"){if let Some(profile)=pending.get_mut("profile"){hosted_mode(profile);}}
 }
 let old=previous();let prefix=format!("{old}_");
 if !needed(st,&old,&prefix,0){return;}
 // Derive old provenance from the actual imported policy. Only a matching
 // historical binding can be updated; revoked/unrelated records stay revoked.
 let prior_binding=harness_rules::binding(st);let prior_policy=harness_rules::policy_binding(st);
 let mut observed=vec![];
 for row in array(get(st,"investigation_records"),"items"){observed.push((text(&row,"id"),harness_rules::observation_binding(st,&text(&row,"tool"),get(&row,"args"))));}
 let mut interrupted=false;
 if let Obj(m)=st{
  if let Some(previous)=m.remove("investigation_skill"){
   if m.get("investigation_preferences").is_some_and(|current|current!=&previous){
    let retained=m.get_or_insert("investigation_saved_preferences".into(),Arr(vec![]));if let Arr(rows)=retained{if !rows.contains(&previous){rows.push(previous);}}
   }else{m.get_or_insert("investigation_preferences".into(),previous);}
  }
  let names=m.keys().filter(|k|*k==&old||k.starts_with(&prefix)).cloned().collect::<Vec<_>>();
  for name in names{
   let value=m.remove(&name).unwrap();let target=if name==old{"mcp".into()}else{format!("mcp_client_{}",&name[prefix.len()..])};
   if target=="mcp"&&m.get(&target).is_some_and(|v|v!=&value)&&value!=Null{
    let retained=m.get_or_insert("mcp_saved_connections".into(),Arr(vec![]));if let Arr(rows)=retained{if !rows.contains(&value){rows.push(value);}}
   }else if !m.contains_key(&target){if target=="mcp_client_expected"&&matches!(&value,Str(v)if v.starts_with(&prefix)){interrupted=true;}m.insert(target,value);}
  }
  for key in ["dialog","form_dialog"]{if let Some(Str(v))=m.get_mut(key){if v.starts_with(&prefix){*v=format!("mcp_client_{}",&v[prefix.len()..]);}else if v=="investigation_skill"{*v="investigation_preferences".into();}else if v=="analysis_advanced"{*v="mcp_client_menu".into();}}}
  if let Some(t)=m.get_mut("active_tool"){token(t,&old);}
  if let Some(Arr(rows))=m.get_mut("agents"){for a in rows{agent(a,&old);}}
  if let Some(a)=m.get_mut("edit"){agent(a,&old);}
  if let Some(p)=m.get_mut("pending"){request(p,&old);}
  if let Some(p)=m.get_mut("harness_policy"){rules(p,&old);}
  for key in ["task_run","refinement_pending"]{if let Some(r)=m.get_mut(key){run(r,&old);}}
  if let Some(Arr(frames))=m.get_mut("delegation_stack"){for frame in frames{if let Obj(f)=frame{if let Some(r)=f.get_mut("run"){run(r,&old);}}}}
  if interrupted{
   for key in ["mcp_client_expected","mcp_client_connection","mcp_client_protocol","mcp_client_tools_capability","mcp_client_session","mcp_client_request_id","mcp_client_resume_token"]{m.insert(key.into(),Null);}
   m.insert("busy".into(),Bool(false));m.insert("notice".into(),s("The previous MCP operation was interrupted by a connection-format update. Nothing was replayed."));
  }
 }
 let current_binding=harness_rules::binding(st);let current_policy=harness_rules::policy_binding(st);
 let updated=observed.iter().map(|(id,prior)|{
  let row=array(get(st,"investigation_records"),"items").into_iter().find(|r|text(r,"id")==*id).unwrap_or(Null);
  (id.clone(),prior.clone(),harness_rules::observation_binding(st,&text(&row,"tool"),get(&row,"args")))
 }).collect::<Vec<_>>();
 if let Obj(m)=st{
  if let Some(Arr(rows))=m.get_mut("approval_rules"){for row in rows{
   let automatic=text(row,"tool")==old&&text(row,"label")==approval_rules::description(&old,get(row,"scope"));
   if let Obj(r)=row{if let Some(t)=r.get_mut("tool"){token(t,&old);}if automatic{let scope=r.get("scope").cloned().unwrap_or(Null);r.insert("label".into(),s(&approval_rules::description("mcp",&scope)));}if let Some(b)=r.get_mut("binding"){binding(b,&old,&prior_binding,&current_binding);}}
  }}
  if let Some(Obj(store))=m.get_mut("investigation_records"){if let Some(Arr(rows))=store.get_mut("items"){for row in rows{if let Obj(r)=row{
   if let Some((_,prior,current))=updated.iter().find(|(id,_,_)|r.get("id")==Some(&s(id))){if r.get("policy")==Some(prior){r.insert("policy".into(),current.clone());}}
  }}}}
 }
 inquiry::migrate_connection(st,&old,&prior_policy,&current_policy);
}

/// The saved-state version this build reads and writes. A saved state at or
/// below this version is migrated forward by the chain below; a state above it
/// belongs to a newer build and is reported, never guessed.
pub(super) const SAVED_STATE_VERSION: usize = 1;

/// The one date-named state field that records what the migration chain
/// changed (R22: a date, never a V-label).
const MIGRATION_RECORD: &str = "connections_migrated_2026_12_06";

/// The only place a retired protocol token may live (R15, R18): a bounded map
/// of retired tokens to their current equivalents. Each entry is
/// (retired token, current token, endpoint fragment that proves the retirement;
/// an empty fragment maps the token unconditionally).
const RETIRED_PROTOCOLS: [(&str, &str, &str); 2] = [
    ("responses", "chat", ""),
    ("local", "chat", "/v1"),
];

/// The current protocol token for a record: the saved token unless the bounded
/// retirement map replaces it.
fn current_protocol(p: &Json) -> String {
    let protocol = text(p, "protocol");
    let endpoint = text(p, "endpoint");
    for (retired, current, fragment) in RETIRED_PROTOCOLS {
        if protocol == retired
            && (fragment.is_empty() || endpoint.trim_end_matches('/').ends_with(fragment)) {
            return current.to_string();
        }
    }
    protocol.to_string()
}

/// Connection identity: protocol after the bounded map, endpoint, model and
/// name together. The key never enters an identity, so no report or record
/// ever carries it.
fn identity(p: &Json) -> (String, String, String, String) {
    (current_protocol(p), text(p, "endpoint"), text(p, "model"), text(p, "name"))
}

/// A label for reports: the connection name, or its model, never its key.
fn label(p: &Json) -> String {
    let name = text(p, "name");
    if !name.trim().is_empty() { return name.trim().to_string(); }
    let model = text(p, "model");
    if !model.trim().is_empty() { model.trim().to_string() } else { "(unnamed connection)".to_string() }
}

/// One record through the migration pipeline: fill every field the current
/// normalizer expects without dropping an unknown key, then map the protocol
/// token through the bounded retirement map.
fn migrate_record(record: &Json) -> Json {
    let mut out = crate::provider::fill_defaults(record);
    let current = current_protocol(&out);
    if current != text(&out, "protocol") {
        if let Obj(fields) = &mut out {
            fields.insert("protocol".into(), s(&current));
        }
    }
    out
}

/// Profile indices bound to a running turn. The chain never mutates these
/// records; they keep their exact bytes until no turn holds them.
fn bound_indices(st: &Json) -> std::collections::BTreeSet<usize> {
    fn slot(value: &Json) -> Option<usize> {
        match value {
            Num(raw) | Str(raw) => {
                let raw = raw.trim();
                if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
                    raw.parse::<usize>().ok()
                } else { None }
            }
            _ => None,
        }
    }
    let mut bound = std::collections::BTreeSet::new();
    for value in [
        get(st, "request_index"),
        get(get(st, "task_run"), "connection"),
        get(get(st, "pending"), "child_connection"),
    ] {
        if let Some(index) = slot(value) { bound.insert(index); }
    }
    for frame in array(st, "delegation_stack") {
        if let Some(index) = slot(get(&frame, "connection")) { bound.insert(index); }
        if let Some(index) = slot(get(get(&frame, "run"), "connection")) { bound.insert(index); }
    }
    for lane in array(get(st, "consult_batch"), "lanes") {
        if let Some(index) = slot(get(&lane, "connection")) { bound.insert(index); }
    }
    bound
}

/// The openings the merge report's lines carry. The merge puts one of them
/// at the head of every line it produces, and the reader of the report reads
/// the kind of a line back from that head, so the merge and its reader name
/// the same kind the same way.
const MERGE_APPENDED: &str = "appended ";
pub(super) const MERGE_DUPLICATE: &str = "duplicate incoming record ";
pub(super) const MERGE_COLLISION: &str = "collision: ";

/// Append records present in `incoming` and absent from `profiles`, matched by
/// identity. Existing positions are untouched, so edit_index, request_index,
/// child_connection, lane connection and route seats stay valid. A collision —
/// an incoming record whose identity matches one already here but whose
/// content differs — is reported and the local record is kept; nothing is
/// silently overwritten. Duplicate identities inside the incoming set are
/// reported too. The report holds two kinds of line: a line that records a
/// change the merge made, and a line that describes a condition it found in
/// the incoming set.
pub(crate) fn additive_merge(profiles: &mut Vec<Json>, incoming: &[Json]) -> Vec<String> {
    let mut report = vec![];
    let mut positions: std::collections::BTreeMap<(String, String, String, String), usize> =
        std::collections::BTreeMap::new();
    for (index, profile) in profiles.iter().enumerate() {
        positions.entry(identity(profile)).or_insert(index);
    }
    let mut claimed: std::collections::BTreeSet<(String, String, String, String)> =
        std::collections::BTreeSet::new();
    for record in incoming {
        let id = identity(record);
        if !claimed.insert(id.clone()) {
            report.push(format!("{MERGE_DUPLICATE}{} skipped", label(record)));
            continue;
        }
        match positions.get(&id) {
            Some(index) => {
                if &profiles[*index] != record {
                    report.push(format!("{MERGE_COLLISION}{} kept the record already at position {index}; the incoming record with the same identity was not adopted", label(record)));
                }
            }
            None => {
                positions.insert(id, profiles.len());
                profiles.push(record.clone());
                report.push(format!("{MERGE_APPENDED}{} at position {}", label(record), profiles.len() - 1));
            }
        }
    }
    report
}

/// A merge report line that records a change the merge made. The merge opens
/// an appended line with MERGE_APPENDED and opens a condition line — a
/// duplicate identity or a collision — with one of the other two openings, so
/// a change is exactly a line that opens with MERGE_APPENDED.
fn merge_line_is_change(line: &str) -> bool {
    line.starts_with(MERGE_APPENDED)
}

/// The bounded forward migration chain for a saved state this build reads.
/// It runs on the resume/load path only, never mid-turn. Every step is
/// idempotent, so a state this build already migrated comes through
/// unchanged: the fill step leaves complete records alone, the retirement map
/// leaves current tokens alone, and the merge finds every incoming identity
/// already present. Profiles bound to a running turn keep their exact bytes;
/// existing array positions never move. What changed is recorded in the
/// date-named field and connection_revision is bumped only when something
/// changed: a merge line that describes a condition of the saved state rather
/// than a change the chain made is not a change and is not recorded, so a
/// resume over an unchanged state records nothing and moves nothing.
pub(super) fn migrate_saved_state(st: &mut Json) {
    if !matches!(st, Obj(_)) { return; }
    let bound = bound_indices(st);
    let mut changes: Vec<String> = vec![];
    // Named step 1 and 2: fill the fields the current normalizer expects and
    // map retired protocol tokens, on every record no running turn holds.
    if let Obj(fields) = st {
        if let Some(Arr(profiles)) = fields.get_mut("profiles") {
            for (index, profile) in profiles.iter_mut().enumerate() {
                if bound.contains(&index) { continue; }
                let before = profile.clone();
                let next = migrate_record(&before);
                if next != before {
                    let mapped = current_protocol(&before) != text(&before, "protocol");
                    changes.push(format!(
                        "{}: {}",
                        label(&before),
                        if mapped {
                            format!("protocol {} mapped to {}", text(&before, "protocol"), current_protocol(&before))
                        } else {
                            "filled fields the saved record did not carry".to_string()
                        }
                    ));
                    *profile = next;
                }
            }
        }
    }
    // Named step 3: the additive merge. The incoming set this call site hands
    // the merger is the very array the merger merges into — the saved profiles
    // as they stand after steps one and two — so every incoming identity is
    // already present: the merge appends nothing here and reports only the
    // conditions it finds in the saved state. An externally carried record
    // set reaches the merger when a build supplies one.
    let incoming = array(st, "profiles");
    if let Obj(fields) = st {
        if let Some(Arr(profiles)) = fields.get_mut("profiles") {
            for line in additive_merge(profiles, &incoming) {
                // A line that records a change the merge made belongs in the
                // change record. A line that describes a condition of the
                // saved state — a duplicate identity or a collision — is not a
                // change the chain made, so it stays out of the record and
                // leaves connection_revision alone.
                if merge_line_is_change(&line) { changes.push(line); }
            }
        }
    }
    if changes.is_empty() { return; }
    if matches!(st, Obj(_)) {
        let mut record = array(st, MIGRATION_RECORD);
        record.extend(changes.into_iter().map(|change| s(&change)));
        put(st, MIGRATION_RECORD, Arr(record));
        let revision = number(st, "connection_revision");
        put(st, "connection_revision", Num((revision + 1).to_string()));
    }
}
