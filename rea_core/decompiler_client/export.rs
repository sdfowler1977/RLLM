use super::decompiler;
use super::project;
use super::{evidence_result, get, nonnegative_integer, number, object, parse_json, reject_unknown, required_text, sha256_hex, text, MAX_SAFE_INTEGER};
use crate::Json;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub fn batch(args: &Json) -> Result<Json, String> {
    let fields = super::as_object(args)?;
    reject_unknown(fields, &["addresses", "detail"])?;
    let empty = Vec::new();
    let addresses = match fields.get("addresses") { None => &empty, Some(value) => value.array().map_err(|_| "addresses must be an array".to_string())? };
    for address in addresses { address.text().map_err(|_| "Every address must be text".to_string())?; }
    if let Some(detail) = fields.get("detail") {
        let detail = detail.text().map_err(|_| "detail must be text".to_string())?;
        if detail != "summary" && detail != "complete" { return Err("detail must be summary or complete".into()); }
    }
    let selectors: Vec<String> = addresses.iter().map(|value| value.text().unwrap_or("").to_owned()).collect();
    let mut items = Vec::new();
    let mut succeeded = 0u64;
    let mut failed = 0u64;
    let project = if selectors.is_empty() { None } else { Some(project::current()?) };
    for selector in &selectors {
        let (identity, body) = match project.as_ref() {
            Some(target) => {
                let identity = decompiler::item_identity(target, selector);
                let outcome = decompiler::decompile_selector(target, selector);
                match (identity, outcome) {
                    (Ok((canonical, name, _)), Ok(body)) if !body.trim().is_empty() => {
                        (resolved_identity(&canonical, name.as_deref()), Ok(body))
                    }
                    (Ok((canonical, name, _)), Ok(_)) => (resolved_identity(&canonical, name.as_deref()), Err("The decompiler returned empty pseudocode".into())),
                    (Ok((canonical, name, _)), Err(error)) => (resolved_identity(&canonical, name.as_deref()), Err(error)),
                    (Err(error), _) => (unknown_identity(&error), Err(error)),
                }
            }
            None => (unknown_identity("No selector was provided"), Err("No selector was provided".into())),
        };
        let mut item_fields = vec![("address", text(selector.as_str())), ("procedure", identity)];
        match body {
            Ok(body) => {
                succeeded += 1;
                item_fields.extend([
                    ("status", text("ok")),
                    ("pseudocode", text(body)),
                    ("limitations", Json::Arr(vec![text("Pseudocode preserves observed bytecode or assembly where source reconstruction is uncertain; it is not recovered original source.")])),
                ]);
            }
            Err(error) => {
                failed += 1;
                item_fields.extend([
                    ("status", text("error")),
                    ("error", error_projection(&error)),
                    ("limitations", Json::Arr(Vec::new())),
                ]);
            }
        }
        items.push(object(item_fields));
    }
    let normalized = object(vec![
        ("items", Json::Arr(items.clone())),
        ("total", number(selectors.len() as u64)),
        ("succeeded", number(succeeded)),
        ("failed", number(failed)),
    ]);
    let params = object(vec![
        ("addresses", Json::Arr(selectors.iter().map(|value| text(value.as_str())).collect())),
        ("detail", fields.get("detail").cloned().unwrap_or_else(|| text("complete"))),
    ]);
    let mut raw_fields = vec![("success", Json::Bool(true)), ("items", Json::Arr(items))];
    if let Some(target) = project.as_ref() {
        raw_fields.extend([("path", text(target.path.as_str())), ("sha256", text(target.digest.as_str()))]);
    }
    let raw = object(raw_fields);
    let limitations = if project.is_some() { vec!["Batch outcomes retain selector order; duplicate selectors remain distinct.".into()] } else { vec!["An empty selector list performs no target access.".into()] };
    Ok(evidence_result("batch_decompile", params, raw, normalized, None, true, limitations))
}

fn resolved_identity(address: &str, name: Option<&str>) -> Json {
    object(vec![
        ("status", text("resolved")),
        ("address", text(address)),
        ("name", name.map(text).unwrap_or(Json::Null)),
    ])
}

fn unknown_identity(message: &str) -> Json {
    object(vec![("status", text("unknown")), ("error", error_projection(message))])
}

fn error_projection(message: &str) -> Json {
    object(vec![
        ("code", text("analysis_error")),
        ("category", text("analysis")),
        ("message", text(message)),
        ("retryable", Json::Bool(false)),
        ("remediation", object(vec![("action", text("Correct the selector or provide an input supported by the local analysis backend."))])),
    ])
}

pub fn all(args: &Json) -> Result<Json, String> {
    let fields = super::as_object(args)?;
    reject_unknown(fields, &["output_directory", "layout", "resume", "retry_failed", "name", "namespace", "address_start", "address_end", "limit"])?;
    let directory = required_text(args, "output_directory")?;
    if directory.is_empty() || directory.contains('\0') { return Err("output_directory must be a nonempty NUL-free path".into()); }
    let root = Path::new(directory);
    if !root.is_absolute() { return Err("output_directory must be an absolute path".into()); }
    let resume = match fields.get("resume") { None => false, Some(Json::Bool(value)) => *value, Some(_) => return Err("resume must be a boolean".into()) };
    let requested_layout = match fields.get("layout") { None => "address", Some(value) => { let value=value.text()?; if value!="address"&&value!="dwarf"&&value!="pdb" { return Err("layout must be address, dwarf, or pdb".into()); } value } };
    if let Some(value) = fields.get("retry_failed") { if value.text()? != "independent_fresh" { return Err("retry_failed must be independent_fresh".into()); } }
    for key in ["name", "namespace", "address_start", "address_end"] { if let Some(value)=fields.get(key) { if value.text()?.is_empty() { return Err(format!("{key} must contain at least one character")); } } }
    let limit = fields.get("limit").map(nonnegative_integer).flatten();
    if fields.contains_key("limit") && !limit.is_some_and(|value| value>0&&value<=MAX_SAFE_INTEGER) { return Err("limit must be a positive safe integer".into()); }
    let existing = inspect_output_root(root, resume)?;
    let target = project::current()?;
    let layout = if requested_layout == "dwarf" && target.pdb_layout.is_some() { "pdb" } else { requested_layout };
    if layout == "pdb" {
        if target.kind != project::ProjectKind::Native { return Err("PDB layout is available only for a native executable with a matching debug sidecar".into()); }
        if target.pdb_layout.is_none() { return Err("PDB layout requires a matching adjacent debug sidecar with procedure records".into()); }
    }
    let inventory = decompiler::inventory(&target)?;
    let all_count = inventory.len();
    let name_filter = fields.get("name").map(|value| value.text().map(str::to_owned)).transpose()?;
    let namespace = fields.get("namespace").map(|value| value.text().map(str::to_owned)).transpose()?;
    let lower = fields.get("address_start").map(|value| parse_numeric_address(value.text().unwrap_or(""))).transpose()?;
    let upper = fields.get("address_end").map(|value| parse_numeric_address(value.text().unwrap_or(""))).transpose()?;
    if let (Some(start),Some(end))=(lower,upper) { if start>end { return Err("address_start must not be greater than address_end".into()); } }
    let mut selected = Vec::new();
    for item in inventory {
        let name_ok = name_filter.as_ref().map(|needle| item.1.contains(needle)).unwrap_or(true);
        let namespace_ok = namespace.as_ref().map(|prefix| item.1.starts_with(prefix)).unwrap_or(true);
        let address_number = numeric_address(&item.0);
        let lower_ok = lower.map(|bound| address_number.is_some_and(|value| value>=bound)).unwrap_or(true);
        let upper_ok = upper.map(|bound| address_number.is_some_and(|value| value<=bound)).unwrap_or(true);
        if name_ok && namespace_ok && lower_ok && upper_ok { selected.push(item); }
    }
    let selected_count = selected.len();
    let excluded = all_count.saturating_sub(selected_count);
    if existing == OutputState::New {
        fs::create_dir(root).map_err(|error| format!("Unable to create output directory: {error}"))?;
    }
    let functions_dir = root.join("functions");
    match fs::create_dir(&functions_dir) {
        Ok(()) => {},
        Err(error) if error.kind()==std::io::ErrorKind::AlreadyExists && functions_dir.is_dir() => {},
        Err(error) => return Err(format!("Unable to create functions directory: {error}")),
    }
    let journal_path = root.join("decompile-journal.jsonl");
    let header = object(vec![
        ("kind", text("header")), ("version", number(1)),
        ("target_sha256", text(target.digest.as_str())),
        ("provider", provider_identity()), ("analysis_profile_digest", Json::Null),
        ("layout", text(layout)), ("requested_layout", text(requested_layout)),
    ]);
    let mut records = if existing == OutputState::Resume { read_journal(&journal_path, &header)? } else { BTreeMap::new() };
    if existing == OutputState::New {
        let mut journal=OpenOptions::new().write(true).create_new(true).open(&journal_path).map_err(|error|format!("Unable to create export journal: {error}"))?;
        writeln!(journal,"{}",header.string()).map_err(|error|format!("Unable to write export journal header: {error}"))?;
    }
    let mut counts = Counts::default();
    let mut failures = Vec::new();
    let mut remaining = selected.len();
    let mut limitations = Vec::new();
    if layout=="dwarf" { limitations.push("Debug compilation-unit paths are unavailable; functions are named by address.".to_string()); }
    if layout=="pdb" && target.pdb_layout.as_ref().is_some_and(|layout| layout.functions.values().all(|function| function.source_file.is_none())) {
        limitations.push("The matched debug sidecar provides procedure symbols but no source-line mappings for the selected image.".to_string());
    }
    if matches!(target.kind, project::ProjectKind::Dex | project::ProjectKind::Apk) { limitations.push("Android method bodies are deterministic pseudocode derived from bytecode; source-level structure and variable names are inferred.".into()); }
    if target.kind==project::ProjectKind::Native { limitations.push("Native exports use decoded instructions with available ABI signature and stack-local metadata plus partial structured control flow; complete type recovery and control-flow structuring remain unavailable.".into()); }
    for (address,name) in selected {
        if limit.is_some_and(|maximum| counts.requested+counts.skipped>=maximum) { break; }
        let pseudocode = decompiler::decompile_selector(&target, &address);
        let body = match pseudocode {
            Ok(body) if !body.trim().is_empty() => body,
            Ok(_) => { counts.requested+=1; counts.failed+=1; let reason="The decompiler returned empty pseudocode"; failures.push(failure_row(&address,&name,reason)); let record=failure_record(&address,&name,reason); append_record(&journal_path,&record)?; records.insert(address.clone(),record); remaining-=1; continue; }
            Err(error) => { counts.requested+=1; counts.failed+=1; failures.push(failure_row(&address,&name,&error)); let record=failure_record(&address,&name,&error); append_record(&journal_path,&record)?; records.insert(address.clone(),record); remaining-=1; continue; }
        };
        let debug_function = if layout == "pdb" {
            numeric_address(&address).and_then(|value| target.pdb_layout.as_ref()?.function_containing(value))
        } else { None };
        let source_location = debug_function.and_then(|function| Some((Path::new(function.source_file.as_deref()?).file_name()?.to_string_lossy().into_owned(), function.line?)));
        let header_text = match source_location.as_ref() {
            Some((file, line)) => format!("// Local pseudocode for {}\n// Source: {}:{}\n", address, file, line),
            None => format!("// Local pseudocode for {}\n", address),
        };
        let file_bytes = format!("{header_text}{body}\n").into_bytes();
        let digest = sha256_hex(&file_bytes);
        let relative = if layout == "pdb" {
            let function_name = debug_function.map(|function| function.name.as_str()).unwrap_or(name.as_str());
            let parent = source_location.as_ref().map(|(file, _)| safe_component(file)).unwrap_or_else(|| "unmapped".into());
            format!("functions/{}/{}_{}.c", parent, safe_component(function_name), safe_filename(&address))
        } else { format!("functions/{}.c", safe_filename(&address)) };
        let destination = root.join(&relative);
        if destination.exists() {
            if resume {
                match fs::read(&destination) {
                    Ok(existing_bytes) if sha256_hex(&existing_bytes)==digest => {
                        counts.skipped+=1; remaining-=1;
                        let record=written_record(&address,&name,&relative,&digest);
                        records.insert(address.clone(),record);
                        continue;
                    }
                    Ok(_) => { counts.requested+=1;counts.failed+=1;let reason="The function file already exists and differs from the current pseudocode.";failures.push(failure_row(&address,&name,reason));let record=failure_record(&address,&name,reason);append_record(&journal_path,&record)?;records.insert(address.clone(),record);remaining-=1;continue; }
                    Err(error) => { counts.requested+=1;counts.failed+=1;let reason=format!("The existing function file could not be read: {error}");failures.push(failure_row(&address,&name,&reason));let record=failure_record(&address,&name,&reason);append_record(&journal_path,&record)?;records.insert(address.clone(),record);remaining-=1;continue; }
                }
            } else { return Err("Output directory already contains a function file; pass resume only for a matching prior export".into()); }
        }
        counts.requested+=1;
        if let Some(parent) = destination.parent() {
            if let Err(error) = fs::create_dir_all(parent) {
                counts.failed += 1;
                let reason = format!("The function output directory could not be created: {error}");
                failures.push(failure_row(&address, &name, &reason));
                let record = failure_record(&address, &name, &reason);
                append_record(&journal_path, &record)?;
                records.insert(address.clone(), record);
                remaining = remaining.saturating_sub(1);
                continue;
            }
        }
        match OpenOptions::new().write(true).create_new(true).open(&destination) {
            Ok(mut file) => {
                if let Err(error)=file.write_all(&file_bytes) {
                    counts.failed+=1;let reason=format!("The function file could not be written: {error}");failures.push(failure_row(&address,&name,&reason));let record=failure_record(&address,&name,&reason);append_record(&journal_path,&record)?;records.insert(address.clone(),record);remaining-=1;continue;
                }
                counts.written+=1;
                let record=written_record(&address,&name,&relative,&digest);
                append_record(&journal_path,&record)?;records.insert(address.clone(),record);
            }
            Err(error) => {
                counts.failed+=1;let reason=format!("The function file could not be created: {error}");failures.push(failure_row(&address,&name,&reason));let record=failure_record(&address,&name,&reason);append_record(&journal_path,&record)?;records.insert(address.clone(),record);
            }
        }
        remaining=remaining.saturating_sub(1);
    }
    let omitted=failures.len().saturating_sub(32);
    failures.truncate(32);
    let index_path=root.join("decompile-index.json");
    let index = object(vec![
        ("version", number(1)), ("target_sha256", text(target.digest.as_str())),
        ("provider", provider_identity()), ("analysis_profile_digest", Json::Null),
        ("layout", text(layout)), ("requested_layout", text(requested_layout)), ("layout_status", text(layout_status(layout, &target))),
        ("latest_run", object(vec![
            ("resume", Json::Bool(resume)), ("selected", number(selected_count as u64)), ("excluded", number(excluded as u64)),
            ("selection", object(vec![
                ("name", name_filter.map(text).unwrap_or(Json::Null)), ("namespace", namespace.map(text).unwrap_or(Json::Null)),
                ("address_start", fields.get("address_start").cloned().unwrap_or(Json::Null)), ("address_end", fields.get("address_end").cloned().unwrap_or(Json::Null)),
                ("limit", limit.map(number).unwrap_or(Json::Null)),
            ])),
            ("inventory_limitations", Json::Arr(target.limitations.iter().cloned().map(text).collect())),
        ])),
        ("limitations", Json::Arr(limitations.iter().cloned().map(text).collect())),
        ("functions", Json::Arr(records.values().map(index_record).collect())),
    ]);
    fs::write(&index_path,index.string()).map_err(|error|format!("Unable to write export index: {error}"))?;
    Ok(object(vec![
        ("output_directory", text(root.to_string_lossy().as_ref())),
        ("index_path", text(index_path.to_string_lossy().as_ref())),
        ("layout", text(layout)), ("requested_layout", text(requested_layout)), ("layout_status", text(layout_status(layout, &target))),
        ("counts", object(vec![
            ("selected",number(selected_count as u64)),("excluded",number(excluded as u64)),("requested",number(counts.requested)),
            ("written",number(counts.written)),("failed",number(counts.failed)),("external",number(0)),("skipped",number(counts.skipped)),("remaining",number(remaining as u64)),
        ])),
        ("failures",Json::Arr(failures)),("failures_omitted",number(omitted as u64)),
        ("provider",provider_identity()),("analysis_profile_digest",Json::Null),("target_sha256",text(target.digest)),
        ("inventory_limitations",Json::Arr(target.limitations.into_iter().map(text).collect())),
        ("limitations",Json::Arr(limitations.into_iter().map(text).collect())),("resume",Json::Bool(resume)),
    ]))
}

#[derive(Clone,Copy,PartialEq,Eq)]
enum OutputState { New, Resume }
#[derive(Default)]
struct Counts { requested:u64, written:u64, failed:u64, skipped:u64 }

fn inspect_output_root(root:&Path,resume:bool)->Result<OutputState,String>{
    let name=root.file_name().and_then(|value|value.to_str()).unwrap_or("");
    if name.is_empty()||name=="."||name==".."{return Err("The output directory name is invalid.".into())}
    match fs::symlink_metadata(root){
        Ok(meta) if meta.file_type().is_symlink()=>Err("The output directory must be a real directory, not a symlink.".into()),
        Ok(meta) if !meta.is_dir()=>Err("The output path exists and is not a directory.".into()),
        Ok(_) if !resume=>Err("Output directory already exists. Pass resume to continue an export that matches this target and analysis profile.".into()),
        Ok(_)=>{let journal=root.join("decompile-journal.jsonl");if !journal.is_file(){return Err("Resume requires an existing export journal.".into())}Ok(OutputState::Resume)},
        Err(error) if error.kind()==std::io::ErrorKind::NotFound&&resume=>Err("Resume requires an existing export directory. Omit resume to start a new export.".into()),
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{let parent=root.parent().ok_or("The output directory's parent does not exist.")?;let resolved=fs::canonicalize(parent).map_err(|_|"The output directory's parent does not exist.")?;if !resolved.is_dir(){return Err("The output directory's parent does not exist.".into())}Ok(OutputState::New)},
        Err(_)=>Err("The output directory could not be inspected.".into()),
    }
}

fn provider_identity()->Json{object(vec![("id",text("rea-local-decompiler")),("name",text("REA local decompiler")),("version",Json::Null)])}

fn index_record(record:&Json)->Json{match record{Json::Obj(fields)=>{let mut values=fields.clone();values.remove("kind");Json::Obj(values)},_=>record.clone()}}

fn read_journal(path:&Path,expected:&Json)->Result<BTreeMap<String,Json>,String>{
    let data=fs::read_to_string(path).map_err(|error|format!("Unable to read export journal: {error}"))?;
    let mut lines=data.lines();
    let first=lines.next().ok_or("Resume journal is empty")?;
    let header=parse_json(first)?;
    if get(&header,"kind")!=get(expected,"kind")||get(&header,"version")!=get(expected,"version")||get(&header,"target_sha256")!=get(expected,"target_sha256")||get(&header,"provider")!=get(expected,"provider")||get(&header,"layout")!=get(expected,"layout")||get(&header,"analysis_profile_digest")!=get(expected,"analysis_profile_digest"){
        return Err("Resume journal does not match the current target, provider, or layout".into());
    }
    let mut records=BTreeMap::new();
    for line in lines{if line.trim().is_empty(){continue}let record=parse_json(line)?;if get(&record,"kind")!=&text("function"){return Err("Resume journal contains an invalid function record".into())}let address=super::required_text(&record,"address")?.to_owned();records.insert(address,record);}
    Ok(records)
}

fn append_record(path:&Path,record:&Json)->Result<(),String>{
    let mut journal=OpenOptions::new().append(true).open(path).map_err(|error|format!("Unable to append export journal: {error}"))?;
    writeln!(journal,"{}",record.string()).map_err(|error|format!("Unable to append export journal: {error}"))
}

fn written_record(address:&str,name:&str,path:&str,digest:&str)->Json{object(vec![
    ("kind",text("function")),("address",text(address)),("name",text(name)),("status",text("written")),
    ("relative_path",text(path)),("sha256",text(digest)),
    ("body",object(vec![("available",Json::Bool(false)),("reason",text("Body ranges were not separately observed by this export."))])),
])}

fn failure_record(address:&str,name:&str,reason:&str)->Json{object(vec![
    ("kind",text("function")),("address",text(address)),("name",text(name)),("status",text("failed")),
    ("body",object(vec![("available",Json::Bool(false)),("reason",text("Body ranges were not separately observed by this export."))])),
    ("failure",object(vec![("code",text("decompile_failed")),("message",text(reason))])),
])}

fn failure_row(address:&str,name:&str,reason:&str)->Json{object(vec![("address",text(address)),("name",text(name)),("code",text("decompile_failed")),("message",text(reason))])}

fn safe_filename(address:&str)->String{
    let sanitized:String=address.chars().map(|ch|if ch.is_ascii_alphanumeric()||matches!(ch,'.'|'_'|'-'){ch}else{'_'}).take(120).collect();
    let suffix=&sha256_hex(address.as_bytes())[..12];
    format!("{}_{}",if sanitized.is_empty(){"function"}else{sanitized.as_str()},suffix)
}

fn safe_component(value: &str) -> String {
    let sanitized: String = value.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' { ch } else { '_' }).take(48).collect();
    if sanitized.is_empty() { "function".into() } else { sanitized }
}

fn layout_status(layout: &str, target: &project::Project) -> &'static str {
    match layout {
        "pdb" if target.pdb_layout.as_ref().is_some_and(|debug| debug.functions.values().any(|function| function.source_file.is_some() && function.line.is_some())) => "pdb_symbols_and_source_lines",
        "pdb" => "pdb_symbols_only",
        "dwarf" => "debug_layout_unavailable",
        _ => "address",
    }
}

fn parse_numeric_address(value:&str)->Result<u64,String>{numeric_address(value).ok_or_else(||format!("Address bound {value} must be a hexadecimal numeric address"))}
fn numeric_address(value:&str)->Option<u64>{let (_,last)=value.rsplit_once(':').unwrap_or(("",value));let hex=last.strip_prefix("0x").or_else(||last.strip_prefix("0X"))?;u64::from_str_radix(hex,16).ok()}

