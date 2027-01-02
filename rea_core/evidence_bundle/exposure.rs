use super::*;
use crate::application::incremental_digest::Digest;
#[path = "archive.rs"]
mod archive;
use std::io::Read;
use std::path::PathBuf;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

static NATIVE_PROBE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const LIMITATION: &str = "This report states what static analysis of the selected artifact recovered. It does not establish that the application is secure.";
const CHECKS: [&str; 15] = [
    "javascript.source_map_sources", "javascript.source_maps", "electron.run_as_node",
    "electron.asar_integrity", "electron.only_load_from_asar", "electron.node_cli_inspect",
    "packaging.extractable_payload", "native.debug_companions", "native.pdb_path",
    "go.build_paths", "rust.dependency_metadata", "text.credential_markers",
    "native.hardening", "macho.hardened_runtime", "android.manifest",
];
const ALLOWANCES: [&str; 8] = [
    "Selected file reads stop at 268435456 bytes.",
    "Text member scans read at most 262144 bytes each and 4194304 bytes in total.",
    "HTML script targets keep at most 1048576 bytes of resolved paths. Later targets stay unassessed.",
    "Local source map targets keep at most 1048576 bytes of resolved paths. Later targets stay unassessed.",
    "Source map scans read at most 32 maps and 1048576 bytes each. sourcesContent text is counted and then dropped.",
    "Other files and package members are identified from their first 4096 bytes, and those without a NUL byte in that prefix are scanned as text. Up to 64 packaged PE images are read for debug records, 262144 bytes each.",
    "Packaged ELF, Mach-O, and PE images are read in full and copied to a temporary file to probe for an embedded package. They share one max_file_bytes allowance, and an image that does not fit is not probed.",
    "Go, Rust, and Electron fuse readers run on at most 4 native images.",
];

#[derive(Default)]
struct Scan {
    files: Vec<(PathBuf, String, u64)>,
    omissions: Vec<Json>,
    limitations: Vec<String>,
    source_embedded: usize,
    source_plain: usize,
    source_unparsed: usize,
    source_skipped: usize,
    source_samples: Vec<String>,
    source_embedded_paths: Vec<String>,
    source_plain_paths: Vec<String>,
    companion_paths: Vec<String>,
    pdb_paths: Vec<String>,
    text_members: usize,
    skipped_text: usize,
    credential_hits: Vec<(String,String,usize)>,
    omitted_hits: usize,
    extractable_formats: BTreeSet<String>,
    extractable_readable: usize,
    extractable_unreadable: usize,
    embedded_native_images: usize,
    embedded_expanded_bytes: usize,
    native_probe_bytes: u64,
    native_probe_incomplete: bool,
    skipped_companions: usize,
    packaged_pe_reads: usize,
    embedded_members: VecDeque<archive::Member>,
    coverage_unknown: bool,
}

fn num(value: usize) -> Json { Num(value.to_string()) }
fn str_array(values: impl IntoIterator<Item = String>) -> Json { Arr(values.into_iter().map(|value| s(&value)).collect()) }

fn bytes_sha256(bytes: &[u8]) -> String { digest_bytes(bytes) }

pub(super) fn audit_release_exposure(args: &Json) -> Result<Json> {
    let path=text(args,"path").ok_or("Missing path")?;
    if path.is_empty()||path.contains('\0'){return Err("Invalid path".into());}
    let requested=Path::new(path);
    if !requested.is_absolute(){return Err("path must be an absolute local path".into());}
    let metadata=fs::symlink_metadata(requested).map_err(|error|error.to_string())?;
    if metadata.file_type().is_symlink(){return Err(format!("Selected artifact is a symlink: {path}."));}
    if !metadata.is_file()&&!metadata.is_dir(){return Err("Expected a local application artifact, directory, or executable".into());}
    let max_file_bytes=u64_value(get(args,"max_file_bytes")).unwrap_or(268_435_456);
    if max_file_bytes==0||max_file_bytes>268_435_456{return Err("max_file_bytes must be a positive integer no greater than 268435456".into());}
    // The validated request becomes the audit's typed input object; every
    // path decision and read bound below descends from its two fields.
    let input=ExposureInput { path, max_file_bytes };
    let selected=fs::canonicalize(requested).map_err(|error|error.to_string())?;
    let selected_text=input.path.to_owned();
    let selected_directory=metadata.is_dir();
    let mut scan=Scan::default();
    if selected_directory { inventory(&selected,&selected,&mut scan)?; }
    else {
        scan.files.push((selected.clone(),selected_text.clone(),metadata.len()));
        discover_siblings(&selected,&mut scan);
    }
    scan.files.sort_by(|a,b|a.1.encode_utf16().cmp(b.1.encode_utf16()));
    if !selected_directory&&metadata.len()>input.max_file_bytes{return Err(format!("Selected file is {} bytes, above max_file_bytes ({}).",metadata.len(),input.max_file_bytes));}
    inspect_files(&mut scan,input.max_file_bytes)?;
    let native_package_recognized=scan.extractable_formats.iter().any(|format|matches!(format.as_str(),"node-sea"|"bun-standalone"|"deno-standalone"|"dotnet-bundle"|"pyinstaller"));
    if !selected_directory&&is_native_file(&selected)&&!native_package_recognized {
        let limitation="Inventory covers root bytes only; child container entries were not examined.".to_owned();
        if !scan.limitations.contains(&limitation){scan.limitations.push(limitation);}
    }
    let target_kind=if selected_directory&&selected.extension().and_then(|v|v.to_str()).is_some_and(|v|v.eq_ignore_ascii_case("app")){"app"}else if selected_directory{"directory"}else if selected.extension().and_then(|v|v.to_str()).is_some_and(|v|v.eq_ignore_ascii_case("asar")){"asar"}else if is_native_file(&selected){"executable"}else{"file"};
    let format=if selected_directory{"directory".to_owned()}else{format_of(&selected)};
    let sha=if selected_directory {None}else{Some(file_digest(&selected)?)};
    let target=obj(vec![("selected_path",s(&selected_text)),("kind",s(target_kind)),("format",s(&format)),("sha256",sha.map(|v|s(&v)).unwrap_or(Null))]);
    let checks=build_checks(&scan,&selected_text,target_kind);
    let summary=summarize(&checks);
    let sibling_listing_limitation="The directory beside the selected file could not be listed completely.";
    let mut limitations=vec![LIMITATION.to_owned()];
    limitations.extend(scan.limitations.iter().filter(|item|item.as_str()!=sibling_listing_limitation).cloned());
    if scan.limitations.iter().any(|item|item==sibling_listing_limitation){limitations.push(sibling_listing_limitation.to_owned());}
    // The release report is serialized through its declared output shape.
    let shape=ReleaseReportOutputShape {
        target,
        checks,
        summary,
        coverage: obj(vec![("allowances",Arr(ALLOWANCES.iter().map(|item|s(item)).collect())),("omitted",Arr(scan.omissions.clone()))]),
        limitations,
    };
    let report=obj(vec![
        ("target",shape.target),("checks",Arr(shape.checks)),("summary",shape.summary),
        ("coverage",shape.coverage),
        ("limitations",str_array(shape.limitations)),
    ]);
    Ok(wrapped_result(report))
}

fn inventory(root:&Path,dir:&Path,scan:&mut Scan)->Result<()> {
    let entries=match fs::read_dir(dir){Ok(entries)=>entries,Err(error)=>{scan.coverage_unknown=true;scan.limitations.push(format!("A directory could not be listed: {error}"));return Ok(())}};
    for entry in entries {
        let entry=match entry{Ok(item)=>item,Err(error)=>{scan.coverage_unknown=true;scan.limitations.push(format!("A directory entry could not be read: {error}"));continue}};
        let path=entry.path();let info=match fs::symlink_metadata(&path){Ok(info)=>info,Err(error)=>{scan.coverage_unknown=true;scan.limitations.push(format!("An artifact entry could not be inspected: {error}"));continue}};
        if info.file_type().is_symlink(){scan.coverage_unknown=true;scan.omissions.push(obj(vec![("subject",s("symbolic links")),("count",num(1)),("reason",s("Artifact readers do not follow symbolic links."))]));continue;}
        if info.is_dir(){inventory(root,&path,scan)?;continue;}
        if info.is_file(){
            if scan.files.len()>=65_536 {scan.coverage_unknown=true;scan.omissions.push(obj(vec![("subject",s("inventory entries")),("count",num(1)),("reason",s("The inventory entry allowance was reached."))]));return Ok(());}
            let relative=path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\',"/");
            scan.files.push((path,relative,info.len()));
        }
    }
    Ok(())
}

fn note_incomplete_siblings(scan:&mut Scan){
    scan.skipped_companions=scan.skipped_companions.saturating_add(1);
    let limitation="The directory beside the selected file could not be listed completely.".to_owned();
    if !scan.limitations.contains(&limitation){scan.limitations.push(limitation);}
}

fn discover_siblings(selected:&Path,scan:&mut Scan){
    let Some(parent)=selected.parent() else{return};
    let Some(stem)=selected.file_stem().and_then(|value|value.to_str()) else{return};
    let entries=match fs::read_dir(parent){Ok(entries)=>entries,Err(_)=>{note_incomplete_siblings(scan);return}};
    let mut listed=0usize;
    for entry in entries{
        let entry=match entry{Ok(entry)=>entry,Err(_)=>{note_incomplete_siblings(scan);continue}};
        if listed>=4096{note_incomplete_siblings(scan);break;}
        listed+=1;
        let path=entry.path();if path==selected{continue;}
        let info=match fs::symlink_metadata(&path){Ok(info)=>info,Err(_)=>{note_incomplete_siblings(scan);continue}};
        if info.file_type().is_symlink(){continue;}if !info.is_file(){continue;}
        let name=path.file_name().and_then(|value|value.to_str()).unwrap_or("").to_owned();
        let lower=name.to_ascii_lowercase();let base=stem.to_ascii_lowercase();
        let adjacent=lower.starts_with(&base)&&[".pdb",".debug",".dsym",".map"].iter().any(|extension|lower.ends_with(extension));
        if adjacent{scan.files.push((path,name,info.len()));}
    }
}

fn inspect_files(scan:&mut Scan,max_file_bytes:u64)->Result<()> {
    let mut text_budget=4*1024*1024usize;let mut map_count=0usize;let mut map_bytes=0usize;let mut total_bytes=0u64;
    for (path,logical,size) in scan.files.clone(){
        total_bytes=total_bytes.saturating_add(size);
        if total_bytes>2_147_483_648 {scan.coverage_unknown=true;scan.omissions.push(obj(vec![("subject",s("inventory bytes")),("count",num(1)),("reason",s("The inventory byte allowance was reached."))]));break;}
        let lower=logical.to_ascii_lowercase();
        let archive_probe=read_prefix(&path,(size.min(4)) as usize)?;
        if let Some(format)=archive::kind(&lower,&archive_probe) {
            scan.extractable_formats.insert(format.to_owned());
            if size as u64 > max_file_bytes || size > 1_073_741_824 {
                scan.extractable_unreadable+=1;scan.coverage_unknown=true;
                scan.limitations.push(format!("Package {logical} exceeds the configured read allowance; its members remain unknown."));
            } else {
                let bytes=read_prefix(&path,size as usize)?;
                match archive::extract(&logical,&bytes,1) {
                    Ok(members)=>{
                        enqueue_members(scan,&logical,members);
                    }
                    Err(reason)=>{scan.extractable_unreadable+=1;scan.coverage_unknown=true;scan.limitations.push(format!("Package {logical} could not be fully decoded: {reason}."));}
                }
            }
        }
        if is_native_file(&path) {
            let remaining = max_file_bytes.saturating_sub(scan.native_probe_bytes);
            if size <= remaining {
                let bytes = read_prefix(&path, size as usize)?;
                if bytes.len() as u64 == size {
                    scan.native_probe_bytes = scan.native_probe_bytes.saturating_add(size);
                    if is_pe_file(&path) {
                        if let Some(pdb) = codeview_path(&bytes) { push(&mut scan.pdb_paths, pdb); }
                    }
                    probe_native_package(scan, &logical, Some(&path), None, max_file_bytes)?;
                } else {
                    scan.coverage_unknown = true;
                    scan.native_probe_incomplete = true;
                    scan.limitations.push(format!("Native image {logical} changed or could not be read in full for embedded-package probing; embedded payload absence remains unknown."));
                }
            } else {
                scan.coverage_unknown = true;
                scan.native_probe_incomplete = true;
                scan.limitations.push(format!("Native image {logical} did not fit the shared max_file_bytes embedded-package probe allowance; embedded payload absence remains unknown."));
            }
        }
        if lower.ends_with(".pdb")||lower.ends_with(".debug")||lower.ends_with(".dsym")||lower.ends_with(".map")&& !lower.ends_with(".js.map")&&!lower.ends_with(".mjs.map")&&!lower.ends_with(".ts.map") {push(&mut scan.companion_paths,logical.clone());}
        if lower.ends_with(".map") {
            if map_count>=32 {scan.source_skipped+=1;continue;} map_count+=1;
            let read_len=(size.min(1_048_576) as usize).min((1_048_576usize).saturating_sub(map_bytes));
            if read_len==0 {scan.source_skipped+=1;continue;}
            let bytes=read_prefix(&path,read_len)?;map_bytes+=bytes.len();
            if let Ok(source)=std::str::from_utf8(&bytes){
                match crate::parse(source){
                    Ok(value)=>{let embedded=contains_sources_content(&value);if embedded{scan.source_embedded+=1;push(&mut scan.source_embedded_paths,logical.clone());}else{scan.source_plain+=1;push(&mut scan.source_plain_paths,logical.clone());}push(&mut scan.source_samples,logical.clone());},
                    Err(_)=>{scan.source_unparsed+=1;push(&mut scan.source_samples,logical.clone());}
                }
            }else{scan.source_unparsed+=1;push(&mut scan.source_samples,logical.clone());}
            continue;
        }
        if size==0{continue;}
        let text_prefix=read_prefix(&path,(size.min(4096)) as usize)?;
        if text_prefix.contains(&0){continue;}
        if !is_text_name(&lower)&&text_prefix.is_empty(){continue;}
        if text_budget==0||size>262_144 {scan.skipped_text+=1;continue;}
        let length=(size.min(262_144) as usize).min(text_budget);if length==0{scan.skipped_text+=1;continue;}
        let bytes=read_prefix(&path,length)?;text_budget=text_budget.saturating_sub(bytes.len());
        let Ok(content)=std::str::from_utf8(&bytes) else {scan.skipped_text+=1;continue};
        scan.text_members+=1;scan_markers(scan,content,&logical);
    }
    let mut embedded_bytes=0usize;
    while let Some(member)=scan.embedded_members.pop_front(){
        embedded_bytes=embedded_bytes.saturating_add(member.data.len());
        if embedded_bytes>536_870_912 {scan.coverage_unknown=true;scan.extractable_unreadable+=1;scan.omissions.push(obj(vec![("subject",s("embedded package bytes")),("count",num(1)),("reason",s("The nested package expansion allowance was reached."))]));break;}
        let lower=member.name.to_ascii_lowercase();
        if let Some(format)=archive::kind(&lower,&member.data){
            scan.extractable_formats.insert(format.to_owned());
            if member.depth>=4 {scan.extractable_unreadable+=1;scan.coverage_unknown=true;scan.limitations.push(format!("Nested package {} exceeded the nesting allowance.",member.name));continue;}
            match archive::extract(&member.name,&member.data,member.depth+1){
                Ok(members)=>{enqueue_members(scan,&member.name,members);}
                Err(reason)=>{scan.extractable_unreadable+=1;scan.coverage_unknown=true;scan.limitations.push(format!("Nested package {} could not be fully decoded: {reason}.",member.name));}
            }
            continue;
        }
        if lower.ends_with(".pdb")||lower.ends_with(".debug")||lower.ends_with(".dsym")||lower.ends_with(".map")&&!lower.ends_with(".js.map")&&!lower.ends_with(".mjs.map")&&!lower.ends_with(".ts.map"){push(&mut scan.companion_paths,member.name.clone());}
        if lower.ends_with(".map"){
            if map_count>=32{scan.source_skipped+=1;continue;}map_count+=1;
            let read_len=member.data.len().min(1_048_576).min(1_048_576usize.saturating_sub(map_bytes));
            if read_len==0{scan.source_skipped+=1;continue;}map_bytes+=read_len;
            if let Ok(source)=std::str::from_utf8(&member.data[..read_len]){match crate::parse(source){Ok(value)=>{if contains_sources_content(&value){scan.source_embedded+=1;push(&mut scan.source_embedded_paths,member.name.clone());}else{scan.source_plain+=1;push(&mut scan.source_plain_paths,member.name.clone());}push(&mut scan.source_samples,member.name.clone());},Err(_)=>{scan.source_unparsed+=1;push(&mut scan.source_samples,member.name.clone());}}}else{scan.source_unparsed+=1;push(&mut scan.source_samples,member.name.clone());}
            continue;
        }
        if is_native_bytes(&member.data){
            scan.embedded_native_images+=1;
            if member.data.starts_with(b"MZ") && scan.packaged_pe_reads<64 && member.data.len()<=262_144 {
                scan.packaged_pe_reads+=1;
                if let Some(pdb)=codeview_path(&member.data){push(&mut scan.pdb_paths,pdb);}
            }
            let size = member.data.len() as u64;
            if size <= max_file_bytes.saturating_sub(scan.native_probe_bytes) {
                scan.native_probe_bytes = scan.native_probe_bytes.saturating_add(size);
                probe_native_package(scan, &member.name, None, Some(&member.data), max_file_bytes)?;
            } else {
                scan.coverage_unknown = true;
                scan.native_probe_incomplete = true;
                scan.limitations.push(format!("Embedded native image {} did not fit the shared max_file_bytes embedded-package probe allowance; embedded payload absence remains unknown.", member.name));
            }
            continue;
        }
        if member.data.is_empty(){continue;}
        if member.data[..member.data.len().min(4096)].contains(&0){continue;}
        if text_budget==0||member.data.len()>262_144{scan.skipped_text+=1;continue;}
        let length=member.data.len().min(262_144).min(text_budget);let bytes=&member.data[..length];text_budget=text_budget.saturating_sub(length);
        let Ok(content)=std::str::from_utf8(bytes)else{scan.skipped_text+=1;continue};scan.text_members+=1;scan_markers(scan,content,&member.name);
    }
    if scan.skipped_companions>0 {
        scan.omissions.push(obj(vec![
            ("subject",s("debug companions")),
            ("count",num(scan.skipped_companions)),
            ("reason",s("A .map file without a JavaScript name could not be classified, or the listing beside the selected file was incomplete.")),
        ]));
    }
    if scan.coverage_unknown {scan.omissions.push(obj(vec![("subject",s("native images")),("count",num(1)),("reason",s("Some artifact entries may not have been reached."))]));}
    if scan.omissions.is_empty(){scan.omissions=Vec::new();}
    let _=max_file_bytes;
    Ok(())
}

fn probe_native_package(
    scan:&mut Scan,
    image_name:&str,
    image_path:Option<&Path>,
    image_bytes:Option<&[u8]>,
    max_file_bytes:u64,
)->Result<()> {
    let sequence=NATIVE_PROBE_SEQUENCE.fetch_add(1,Ordering::Relaxed);
    let scratch=crate::root_hygiene::runtime_scratch_root();
    fs::create_dir_all(&scratch).map_err(|error|format!("Could not create native image probe directory: {error}"))?;
    let temporary_root=scratch.join(format!("rea-release-native-{}-{sequence}",std::process::id()));
    fs::create_dir(&temporary_root).map_err(|error|format!("Could not create native image probe directory: {error}"))?;
    let extraction_root=temporary_root.join("expanded");
    let result=(||->Result<()> {
        let selected=if let Some(path)=image_path {path.to_path_buf()} else {
            let path=temporary_root.join("image.bin");
            fs::write(&path,image_bytes.ok_or("Native image probe received no bytes")?)
                .map_err(|error|format!("Could not snapshot embedded native image {image_name}: {error}"))?;
            path
        };
        let arguments=obj(vec![
            ("path",s(&selected.to_string_lossy())),
            ("output_root",s(&extraction_root.to_string_lossy())),
        ]);
        let evidence=match crate::artifact_formats::call("extract_artifact",&arguments){
            Ok(evidence)=>evidence,
            Err(error) if ["pe","elf","mach-o","mach-o-universal"].iter().any(|format|error.contains(&format!("Artifact format has no extraction reader: {format}")))=>return Ok(()),
            Err(error)=>return Err(error),
        };
        let report=get(&evidence,"normalized_result");
        let manifest=get(report,"manifest");
        let identity_format=text(get(get(&evidence,"subject"),"identity"),"format").unwrap_or("");
        let root_format=text(manifest,"root_format").unwrap_or(identity_format);
        let recognized=matches!(root_format,"node-sea"|"bun-standalone"|"deno-standalone"|"dotnet-bundle"|"pyinstaller");
        if recognized{scan.extractable_formats.insert(root_format.to_owned());}
        if text(get(report,"coverage"),"status")!=Some("complete"){
            scan.coverage_unknown=true;
            scan.native_probe_incomplete=true;
            for limitation in array(&evidence,"limitations").unwrap_or(&[]).iter().filter_map(|item|item.text().ok()){
                if !scan.limitations.iter().any(|existing|existing==limitation){scan.limitations.push(limitation.to_owned());}
            }
        }
        for artifact in array(report,"artifacts").unwrap_or(&[]) {
            let relative=text(artifact,"relative_path").ok_or("Native image extraction omitted a relative path")?;
            let output=extraction_root.join(relative);
            let canonical_root=fs::canonicalize(&extraction_root).map_err(|error|error.to_string())?;
            let metadata=fs::symlink_metadata(&output).map_err(|error|format!("Could not inspect extracted member {relative}: {error}"))?;
            if metadata.file_type().is_symlink()||!metadata.is_file(){return Err(format!("Extracted member is not a regular file: {relative}"));}
            let canonical_output=fs::canonicalize(&output).map_err(|error|error.to_string())?;
            if !canonical_output.starts_with(&canonical_root){return Err(format!("Extracted member escaped its temporary root: {relative}"));}
            let expected=u64_value(get(artifact,"bytes_written")).unwrap_or(u64::MAX);
            if expected>536_870_912||scan.embedded_expanded_bytes.saturating_add(expected as usize)>536_870_912{
                scan.coverage_unknown=true;
                scan.extractable_unreadable=scan.extractable_unreadable.saturating_add(1);
                scan.omissions.push(obj(vec![("subject",s("expanded package bytes")),("count",num(1)),("reason",s("The cumulative embedded payload allowance was reached."))]));
                continue;
            }
            let data=fs::read(&canonical_output).map_err(|error|format!("Could not read extracted member {relative}: {error}"))?;
            let digest=bytes_sha256(&data);
            if data.len() as u64!=expected||text(artifact,"sha256")!=Some(digest.as_str()){
                scan.coverage_unknown=true;
                scan.limitations.push(format!("Extracted native package member {relative} failed its recorded byte count or digest."));
                continue;
            }
            scan.embedded_expanded_bytes=scan.embedded_expanded_bytes.saturating_add(data.len());
            scan.extractable_readable=scan.extractable_readable.saturating_add(1);
            let lower=relative.to_ascii_lowercase();
            if let Some(format)=archive::kind(&lower,&data){scan.extractable_formats.insert(format.to_owned());continue;}
            if is_native_bytes(&data){
                scan.embedded_native_images=scan.embedded_native_images.saturating_add(1);
                if data.starts_with(b"MZ")&&scan.packaged_pe_reads<64&&data.len()<=262_144{
                    scan.packaged_pe_reads+=1;
                    if let Some(pdb)=codeview_path(&data){push(&mut scan.pdb_paths,pdb);}
                }
                let size=data.len() as u64;
                if size<=max_file_bytes.saturating_sub(scan.native_probe_bytes){scan.native_probe_bytes=scan.native_probe_bytes.saturating_add(size);}
                else{scan.coverage_unknown=true;scan.native_probe_incomplete=true;scan.limitations.push(format!("Embedded native image {relative} did not fit the shared max_file_bytes embedded-package probe allowance; embedded payload absence remains unknown."));}
                continue;
            }
            scan.embedded_members.push_back(archive::Member{name:format!("{image_name}!/{relative}"),data,depth:1});
        }
        Ok(())
    })();
    let cleanup=fs::remove_dir_all(&temporary_root).map_err(|error|format!("Could not remove native image probe directory {}: {error}",temporary_root.display()));
    match (result,cleanup){
        (Err(error),Err(cleanup))=>{scan.coverage_unknown=true;scan.native_probe_incomplete=true;scan.extractable_unreadable=scan.extractable_unreadable.saturating_add(1);scan.limitations.push(format!("Could not probe {image_name} for an embedded package: {error}; {cleanup}."));},
        (Err(error),_)=>{scan.coverage_unknown=true;scan.native_probe_incomplete=true;scan.extractable_unreadable=scan.extractable_unreadable.saturating_add(1);scan.limitations.push(format!("Could not probe {image_name} for an embedded package: {error}."));},
        (Ok(()),Err(error))=>{scan.coverage_unknown=true;scan.native_probe_incomplete=true;scan.limitations.push(error);},
        (Ok(()),Ok(()))=>{},
    }
    Ok(())
}

fn enqueue_members(scan:&mut Scan,prefix:&str,members:Vec<archive::Member>){
    let addition=members.iter().fold(0usize,|total,member|total.saturating_add(member.data.len()));
    if scan.embedded_expanded_bytes.saturating_add(addition)>536_870_912 {
        scan.coverage_unknown=true;scan.extractable_unreadable+=1;
        scan.omissions.push(obj(vec![("subject",s("expanded package bytes")),("count",num(1)),("reason",s("The cumulative embedded payload allowance was reached."))]));
        return;
    }
    scan.embedded_expanded_bytes+=addition;
    scan.extractable_readable=scan.extractable_readable.saturating_add(members.len());
    for mut member in members{member.name=format!("{prefix}!/{}",member.name);scan.embedded_members.push_back(member);}
}

fn is_native_bytes(bytes:&[u8])->bool{bytes.starts_with(b"MZ")||bytes.starts_with(b"\x7fELF")||[b"\xfe\xed\xfa\xce".as_slice(),b"\xce\xfa\xed\xfe",b"\xfe\xed\xfa\xcf",b"\xcf\xfa\xed\xfe",b"\xca\xfe\xba\xbe",b"\xbe\xba\xfe\xca"].iter().any(|magic|bytes.starts_with(magic))}

fn read_prefix(path:&Path,count:usize)->Result<Vec<u8>>{let file=File::open(path).map_err(|error|error.to_string())?;let mut bytes=Vec::with_capacity(count);file.take(count as u64).read_to_end(&mut bytes).map_err(|error|error.to_string())?;Ok(bytes)}
fn contains_sources_content(value:&Json)->bool{match value{Obj(fields)=>fields.get("sourcesContent").is_some_and(|value|!matches!(value,Null))||fields.values().any(contains_sources_content),Arr(items)=>items.iter().any(contains_sources_content),_=>false}}
fn is_text_name(path:&str)->bool{[".cjs",".css",".cts",".env",".html",".htm",".ini",".js",".json",".jsx",".map",".md",".mjs",".mts",".pem",".plist",".toml",".ts",".tsx",".txt",".xml",".yaml",".yml"].iter().any(|ext|path.ends_with(ext))}
fn format_of(path:&Path)->String{
    let extension=path.extension().and_then(|item|item.to_str()).unwrap_or("").to_ascii_lowercase();
    match extension.as_str(){"exe"|"dll"|"sys"=>"pe".into(),"asar"=>"asar".into(),"app"=>"directory".into(),"apk"=>"apk".into(),"zip"=>"zip".into(),"js"|"mjs"|"cjs"|"ts"|"tsx"=>"javascript".into(),"json"=>"json".into(),"map"=>"source-map".into(),"pdf"=>"pdf".into(),_=>sniff_format(path)}
}
fn sniff_format(path:&Path)->String{let bytes=read_prefix(path,4).unwrap_or_default();if bytes.starts_with(b"MZ") {"pe".into()}else if bytes.starts_with(b"\x7fELF"){"elf".into()}else if [b"\xfe\xed\xfa\xce".as_slice(),b"\xce\xfa\xed\xfe",b"\xfe\xed\xfa\xcf",b"\xcf\xfa\xed\xfe",b"\xca\xfe\xba\xbe",b"\xbe\xba\xfe\xca"].iter().any(|magic|bytes.as_slice()==*magic){"mach-o".into()}else{"file".into()}}
fn is_native_file(path:&Path)->bool{matches!(format_of(path).as_str(),"pe"|"mach-o"|"mach-o-universal"|"elf")}
fn is_pe_file(path:&Path)->bool{format_of(path)=="pe"}
fn file_digest(path:&Path)->Result<String>{let mut file=File::open(path).map_err(|error|error.to_string())?;let mut digest=Digest::new();let mut chunk=[0u8;64*1024];loop{let count=file.read(&mut chunk).map_err(|error|error.to_string())?;if count==0{break;}digest.update(&chunk[..count])?;}Ok(digest.finish())}
fn codeview_path(bytes:&[u8])->Option<String>{let start=bytes.windows(4).position(|window|window==b"RSDS")?.checked_add(24)?;let tail=bytes.get(start..)?;let end=tail.iter().position(|byte|*byte==0).unwrap_or(tail.len());let path=std::str::from_utf8(&tail[..end]).ok()?;path.to_ascii_lowercase().ends_with(".pdb").then(||path.to_owned())}
fn push(items:&mut Vec<String>,value:String){if items.len()<8&&!items.contains(&value){items.push(value);}}
fn scan_markers(scan:&mut Scan,content:&str,path:&str){
    let rules=["pem.private_key","aws.access_key_id","github.token","github.refresh_token","github.fine_grained_pat","gitlab.pat","slack.token","stripe.live_secret","google.api_key","npm.token"];
    for (line_index,line) in content.lines().enumerate(){for rule in rules{
        let hit=match rule{
            "pem.private_key"=>line.contains("-----BEGIN PRIVATE KEY-----")||line.contains("-----BEGIN RSA PRIVATE KEY-----")||line.contains("-----BEGIN EC PRIVATE KEY-----")||line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")||line.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
            "aws.access_key_id"=>contains_prefixed_token(line,"AKIA",20,|c|c.is_ascii_uppercase()||c.is_ascii_digit()),
            "github.token"=>["ghp_","gho_","ghu_","ghs_"].iter().any(|prefix|line.contains(prefix)&&line.find(prefix).is_some_and(|pos|line[pos+prefix.len()..].chars().take_while(|c|c.is_ascii_alphanumeric()).count()>=36)),
            "github.refresh_token"=>line.contains("ghr_")&&line.find("ghr_").is_some_and(|pos|line[pos+4..].chars().take_while(|c|c.is_ascii_alphanumeric()).count()>=76),
            "github.fine_grained_pat"=>line.contains("github_pat_")&&line.find("github_pat_").is_some_and(|pos|line[pos+11..].chars().take_while(|c|c.is_ascii_alphanumeric()||*c=='_').count()>=22),
            "gitlab.pat"=>line.find("glpat-").is_some_and(|pos|line[pos+6..].chars().take_while(|c|c.is_ascii_alphanumeric()||*c=='_'||*c=='-').count()>=20),
            "slack.token"=>["xoxb-","xoxp-","xoxa-","xoxr-","xoxs-"].iter().any(|prefix|line.find(prefix).is_some_and(|pos|line[pos+prefix.len()..].chars().take_while(|c|c.is_ascii_alphanumeric()||*c=='-').count()>=10)),
            "stripe.live_secret"=>["sk_live_","rk_live_"].iter().any(|prefix|line.find(prefix).is_some_and(|pos|line[pos+prefix.len()..].chars().take_while(|c|c.is_ascii_alphanumeric()).count()>=16)),
            "google.api_key"=>line.find("AIza").is_some_and(|pos|line[pos+4..].chars().take(35).count()==35&&line[pos+4..].chars().take(35).all(|c|c.is_ascii_alphanumeric()||c=='_'||c=='-')),
            "npm.token"=>line.find("npm_").is_some_and(|pos|line[pos+4..].chars().take_while(|c|c.is_ascii_alphanumeric()).count()>=36),
            _=>false,
        };
        if hit{if scan.credential_hits.len()<32{scan.credential_hits.push((rule.to_owned(),path.to_owned(),line_index+1));}else{scan.omitted_hits+=1;}}
    }}
}
fn contains_prefixed_token(line:&str,prefix:&str,length:usize,valid:impl Fn(char)->bool)->bool{line.find(prefix).is_some_and(|pos|line[pos..].chars().take(length).count()==length&&line[pos..].chars().take(length).all(valid))}

fn build_checks(scan:&Scan,path:&str,target_kind:&str)->Vec<Json>{
    let mut checks=Vec::new();
    let source_status=if scan.source_embedded>0{"exposed"}else if scan.source_unparsed>0||scan.source_skipped>0||scan.coverage_unknown{"unknown"}else{"not_observed"};
    let mut source_counts=vec![("embedded",num(scan.source_embedded)),("without_sources",num(scan.source_plain)),("unparsed",num(scan.source_unparsed)),("skipped",num(scan.source_skipped))];
    checks.push(check(CHECKS[0],source_status,if source_status=="unknown"{"inferred"}else{"observed"},source_counts.clone(),scan.source_samples.clone(),if source_status=="exposed"{locations(&scan.source_embedded_paths,path)}else{target_location(path)},"high","Ship the release without sourcesContent. Remove the source maps or omit sourcesContent from maps that ship.",None));
    let map_status=if scan.source_plain>0{"exposed"}else if scan.source_unparsed>0||scan.source_skipped>0||scan.coverage_unknown{"unknown"}else{"not_observed"};
    checks.push(check(CHECKS[1],map_status,if map_status=="unknown"{"inferred"}else{"observed"},std::mem::take(&mut source_counts),scan.source_samples.clone(),if map_status=="exposed"{locations(&scan.source_plain_paths,path)}else{target_location(path)},"medium","Do not ship source maps beside the release.",None));
    let is_app=target_kind=="app";let is_dir=target_kind=="directory"||is_app;
    let native_count=scan.files.iter().filter(|(p,_,_)|is_native_file(p)).count()+scan.embedded_native_images;
    let fuse_status=if is_app||is_dir {"unknown"} else {"not_applicable"};
    let fuse_remediations=[
        ("high","Set FuseV1Options.RunAsNode to false with @electron/fuses before packaging.",Some("inspect_electron_fuses")),
        ("medium","Set FuseV1Options.EnableEmbeddedAsarIntegrityValidation to true with @electron/fuses. Electron compiles this check for macOS and Windows; an ELF byte stays unknown.",Some("inspect_electron_fuses")),
        ("medium","Set FuseV1Options.OnlyLoadAppFromAsar to true with @electron/fuses so the packaged app loads application code from app.asar.",Some("inspect_electron_fuses")),
        ("medium","Set FuseV1Options.EnableNodeCliInspectArguments to false with @electron/fuses so the packaged app ignores --inspect.",Some("inspect_electron_fuses")),
    ];
    let fuse_samples=if fuse_status=="unknown"{vec![if scan.extractable_formats.contains("asar"){"An ASAR layout was found, but no fuse read has established the Electron build's fuse state.".to_owned()}else{"No ASAR layout was found, and no fuse read has ruled out an asar: false Electron build.".to_owned()}]}else{Vec::new()};
    for (index,(severity,remediation,probe)) in fuse_remediations.iter().enumerate(){checks.push(check(CHECKS[index+2],fuse_status,"inferred",vec![("images",num(native_count)),("implications",num(0))],fuse_samples.clone(),target_location(path),severity,remediation,probe.map(str::to_owned)));}
    let payload_status=if scan.extractable_readable>0{"exposed"}else if scan.extractable_unreadable>0||!scan.extractable_formats.is_empty()||scan.coverage_unknown||scan.native_probe_incomplete{"unknown"}else{"not_observed"};
    checks.push(check(CHECKS[6],payload_status,if payload_status=="unknown"{"inferred"}else{"observed"},vec![("readable_members",num(scan.extractable_readable)),("unreadable_members",num(scan.extractable_unreadable)),("formats",num(scan.extractable_formats.len()))],scan.extractable_formats.iter().cloned().collect(),target_location(path),"low","Readable members are part of this package format. Treat packaged sources as public. This check does not rewrite the artifact.",Some("inspect_artifact".into())));
    let companion_status=if !scan.companion_paths.is_empty(){"exposed"}else if scan.coverage_unknown||scan.skipped_companions>0{"unknown"}else{"not_observed"};
    checks.push(check(CHECKS[7],companion_status,if companion_status=="not_observed"{"observed"}else{"inferred"},vec![("companions",num(scan.companion_paths.len())),("skipped",num(scan.skipped_companions))],scan.companion_paths.clone(),if companion_status=="exposed"{locations(&scan.companion_paths,path)}else{target_location(path)},"medium","Do not ship .pdb, .dSYM, .debug, or linker map files beside the release.",None));
    let pdb_status=if !scan.pdb_paths.is_empty(){"exposed"}else if scan.coverage_unknown{"unknown"}else if native_count==0{"not_applicable"}else{"not_observed"};
    checks.push(check(CHECKS[8],if pdb_status=="exposed"{"exposed"}else{pdb_status},if pdb_status=="unknown"{"inferred"}else{"observed"},vec![("examined",num(scan.files.iter().filter(|(p,_,_)|format_of(p)=="pe").count()+scan.embedded_native_images)),("paths",num(scan.pdb_paths.len())),("failed",num(0))],scan.pdb_paths.clone(),target_location(path),"low","Rebuild without a CodeView PDB path, or accept that the path string is recoverable from the PE. The PDB file itself is a separate check.",None));
    let go_status=if native_count==0{"not_applicable"}else{"unknown"};let rust_status=if native_count==0{"not_applicable"}else{"unknown"};
    checks.push(check(CHECKS[9],go_status,if go_status=="unknown"{"inferred"}else{"observed"},vec![("images",num(native_count)),("paths",num(0))],Vec::new(),target_location(path),"low","Rebuild with -trimpath so file paths are not written into the binary. Module names can remain.",Some("inspect_go_binary".into())));
    checks.push(check(CHECKS[10],rust_status,if rust_status=="unknown"{"inferred"}else{"observed"},vec![("images",num(native_count)),("packages",num(0))],Vec::new(),target_location(path),"low","Omit cargo-auditable metadata from the release if the crate list should not ship.",Some("inspect_rust_binary".into())));
    let credential_status=if !scan.credential_hits.is_empty(){"exposed"}else if scan.skipped_text>0||scan.coverage_unknown{"unknown"}else if scan.text_members==0{"not_applicable"}else{"not_observed"};
    let mut credential_counts=vec![("scanned_members",num(scan.text_members)),("skipped_members",num(scan.skipped_text)),("omitted_hits",num(scan.omitted_hits))];
    for (rule,_,_) in &scan.credential_hits{let current=credential_counts.iter_mut().find(|(key,_)|*key==rule);if let Some((_,value))=current{*value=Num((u64_value(value).unwrap_or(0)+1).to_string())}else{credential_counts.push((rule,num(1)));}}
    let credential_samples=scan.credential_hits.iter().map(|(rule,path,line)|format!("{rule} {path}:{line}")).collect::<Vec<_>>();let credential_locations=scan.credential_hits.iter().map(|(_,path,_)|path.clone()).collect::<Vec<_>>();
    checks.push(check(CHECKS[11],credential_status,if credential_status=="unknown"{"inferred"}else{"observed"},credential_counts,credential_samples,if credential_status=="exposed"{locations(&credential_locations,path)}else{target_location(path)},"high","Remove the provider-prefixed credential from the shipped text and rotate it if it is real. This check reports the rule id and location only.",None));
    checks.push(check(CHECKS[12],"not_assessed","inferred",vec![("assessed",num(0))],Vec::new(),target_location(path),"info","This audit does not assess native hardening. Use inspect_binary_hardening when that tool is available.",Some("inspect_binary_hardening".into())));
    checks.push(check(CHECKS[13],"not_assessed","inferred",vec![("assessed",num(0))],Vec::new(),target_location(path),"info","This audit does not assess the Mach-O hardened runtime. inspect_signature reads code signatures and would change this tool's effects, so it stays a next probe.",Some("inspect_signature".into())));
    checks.push(check(CHECKS[14],"not_assessed","inferred",vec![("assessed",num(0))],Vec::new(),target_location(path),"info","This audit does not read Android manifests. Use inspect_android_package, which needs JADX.",Some("inspect_android_package".into())));
    checks
}

fn check(id:&str,status:&str,confidence:&str,counts:Vec<(&str,Json)>,samples:Vec<String>,locations:Vec<Json>,severity:&str,remediation:&str,next_probe:Option<String>)->Json{
    let severity=if status=="exposed"{s(severity)}else{Null};
    obj(vec![("id",s(id)),("status",s(status)),("severity",severity),("confidence",s(confidence)),("observation",obj(vec![("counts",Obj(counts.into_iter().map(|(key,value)|(key.to_owned(),value)).collect())),("samples",str_array(samples.into_iter().take(8)))])),("locations",Arr(locations.into_iter().take(8).collect())),("remediation",s(remediation)),("next_probe",next_probe.map(|value|s(&value)).unwrap_or(Null))])
}
fn target_location(path:&str)->Vec<Json>{vec![obj(vec![("kind",s("artifact-path")),("path",s(path))])]}
fn locations(paths:&[String],fallback:&str)->Vec<Json>{let mut unique=Vec::new();for path in paths{if !unique.contains(path){unique.push(path.clone());}if unique.len()==8{break;}}if unique.is_empty(){target_location(fallback)}else{unique.into_iter().map(|path|obj(vec![("kind",s("artifact-path")),("path",s(&path))])).collect()}}
fn summarize(checks:&[Json])->Json{
    let status_keys=["exposed","not_observed","not_applicable","unknown","not_assessed"];let severity_keys=["high","medium","low","info"];
    let by_status=Obj(status_keys.iter().map(|key|(key.to_string(),num(checks.iter().filter(|item|text(item,"status")==Some(key)).count()))).collect());
    let by_severity=Obj(severity_keys.iter().map(|key|(key.to_string(),num(checks.iter().filter(|item|text(item,"status")==Some("exposed")&&text(item,"severity")==Some(key)).count()))).collect());
    let highest=severity_keys.iter().find(|key|checks.iter().any(|item|text(item,"status")==Some("exposed")&&text(item,"severity")==Some(key))).copied();
    obj(vec![("by_status",by_status),("by_severity",by_severity),("highest_exposed_severity",highest.map(s).unwrap_or(Null)),("no_exposure_observed_in_assessed_checks",Bool(checks.iter().all(|item|text(item,"status")!=Some("exposed"))))])
}
