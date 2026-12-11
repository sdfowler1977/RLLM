//! Owned device collection, software/persistence evidence and actionable removal plans.
use super::{Json,Json::*,Result,obj,s};
use super::rea_owned::*;
use std::{collections::BTreeMap,path::{Path,PathBuf},process::Command};
use std::time::{Duration, Instant};

fn command_receipt(program: &str, args: &[&str], code: i32, out: &[u8], err: &[u8]) -> Json {
    obj(vec![("program",s(program)),("argv",Arr(args.iter().map(|v|s(v)).collect())),
        ("exit_code",n(code)),("stderr",s(&String::from_utf8_lossy(err))),("stdout_sha256",s(&digest(out)))])
}

fn command(program:&str,args:&[&str])->Result<(Vec<u8>,Json)>{
    let out=Command::new(program).args(args).output().map_err(|e|format!("{program}: {e}"))?;
    let receipt=command_receipt(program,args,out.status.code().unwrap_or(-1),&out.stdout,&out.stderr);
    Ok((out.stdout,receipt))
}
// Reserve a directory atomically. A retry must never scan files left by an earlier attempt.
fn fresh_collection(requested: &Path) -> Result<PathBuf> {
    use std::{fs, io::ErrorKind, sync::atomic::{AtomicU64, Ordering}};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(requested).map_err(|err| format!("{}: {err}", requested.display()))?;
    loop {
        let candidate = requested.join(format!("collection-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("{}: {err}", candidate.display())),
        }
    }
}

fn collect(a:&Json)->Result<(PathBuf,Vec<Json>)>{
    let root=fresh_collection(Path::new(text(a,"path")))?;
    let deadline = Instant::now() + Duration::from_secs(super::workspace_command::DEFAULT_TIMEOUT);
    let mut remaining = (super::archive::project_budget() / 8).min(32 * 1024 * 1024) as usize;
    let mut capture = |program: &str, args: &[&str]| -> Result<(Vec<u8>, Json)> {
        let mut child = Command::new(program);
        child.args(args);
        let (out, err) = super::workspace_command::checked_output(child, deadline, &mut remaining)?;
        let receipt = command_receipt(program, args, 0, &out, &err);
        Ok((out, receipt))
    };
    let mut receipts=Vec::new();
    let transport=text(a,"transport");
    if transport=="adb" {
        let serial=text(a,"serial");
        let mut adb_args=Vec::new();if !serial.is_empty(){adb_args.extend(["-s",serial]);}
        for (name,query) in [("firmware.txt","getprop"),("packages.txt","pm list packages -f -U -i"),("package-details.txt","dumpsys package"),("processes.txt","ps -A"),("listeners.txt","ss -lntup"),("settings.txt","settings list global; settings list secure; settings list system"),("services.txt","dumpsys activity services"),("device-policy.txt","dumpsys device_policy"),("appops.txt","dumpsys appops"),("persistence.txt","ls -la /system/etc/init /vendor/etc/init /product/etc/init /data/local/tmp; cat /system/etc/init/*.rc /vendor/etc/init/*.rc /product/etc/init/*.rc"),("network.txt","dumpsys connectivity; dumpsys netstats")]{
            let mut args=adb_args.clone();args.extend(["shell",query]);let (out,receipt)=capture("adb",&args)?;write(root.join(name),out)?;receipts.push(receipt);
        }
        // Pull every discovered package, including preinstalled television software.
        let packages=String::from_utf8_lossy(&read(root.join("packages.txt"))?).to_string();
        let apk_root=root.join("apks");std::fs::create_dir_all(&apk_root).map_err(|e|e.to_string())?;
        for line in packages.lines(){let Some(after)=line.strip_prefix("package:")else{continue;};let pair=after.split_whitespace().next().unwrap_or("");let Some((remote,package))=pair.rsplit_once('=')else{continue;};
            if !package.chars().all(|c|c.is_ascii_alphanumeric()||c=='.'||c=='_'){continue;}
            let destination=apk_root.join(format!("{package}.apk"));let dest=destination.to_string_lossy();let mut args=adb_args.clone();args.extend(["pull",remote,&dest]);let (_,receipt)=capture("adb",&args)?;receipts.push(receipt);
        }
    } else if transport=="ssh" {
        let target=text(a,"target");if target.is_empty(){return Err("SSH target is required".into());}
        for (name,query) in [("firmware.txt","uname -a; cat /etc/os-release"),("packages.txt","command -v dpkg-query >/dev/null && dpkg-query -W; command -v rpm >/dev/null && rpm -qa; command -v opkg >/dev/null && opkg list-installed"),("processes.txt","ps auxww"),("listeners.txt","ss -lntup || netstat -lntup"),("persistence.txt","systemctl list-unit-files --no-pager; cat /etc/crontab /etc/cron.d/* /etc/init.d/* /etc/systemd/system/*.service /etc/rc.local /etc/ld.so.preload; find /etc -name authorized_keys -exec cat {} \\;"),("network.txt","ip address; ip route; cat /etc/resolv.conf")]{let (out,receipt)=capture("ssh",&["--",target,query])?;write(root.join(name),out)?;receipts.push(receipt);}
        let query="find /etc/systemd/system /etc/init.d /etc/cron.d /etc/profile.d -type f 2>/dev/null; for f in /etc/crontab /etc/rc.local /etc/ld.so.preload; do test ! -f \"$f\" || printf '%s\\n' \"$f\"; done";
        let (list,receipt)=capture("ssh",&["--",target,query])?;receipts.push(receipt);
        for remote in String::from_utf8_lossy(&list).lines(){if !remote.starts_with('/') {continue;}let query=format!("cat -- {}",shell_quote(remote));let (bytes,receipt)=capture("ssh",&["--",target,&query])?;receipts.push(receipt);let local=root.join("filesystem").join(remote.trim_start_matches('/'));if let Some(parent)=local.parent(){std::fs::create_dir_all(parent).map_err(|e|e.to_string())?;}write(local,bytes)?;}
    } else if transport=="local" {
        #[cfg(windows)] {
            for (name,query) in [("firmware.txt","Get-CimInstance Win32_OperatingSystem | Format-List *"),("packages.txt","Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation,UninstallString | ConvertTo-Json -Depth 4"),("processes.txt","Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json"),("listeners.txt","Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ConvertTo-Json"),("persistence.txt","Get-CimInstance Win32_StartupCommand | Format-List *; Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,PathName | Format-List; Get-ScheduledTask | Select-Object TaskName,TaskPath,Actions | Format-List")]{let (out,receipt)=capture("powershell",&["-NoProfile","-Command",query])?;write(root.join(name),out)?;receipts.push(receipt);}
        }
        #[cfg(not(windows))] {
            for (name,query) in [("firmware.txt","uname -a; cat /etc/os-release"),("packages.txt","found=0; for manager in dpkg-query rpm opkg; do command -v $manager >/dev/null || continue; case $manager in dpkg-query) dpkg-query -W;; rpm) rpm -qa;; opkg) opkg list-installed;; esac || exit $?; found=1; done; test $found = 1"),("processes.txt","ps auxww"),("listeners.txt","ss -lntup"),("persistence.txt",r#"for f in /etc/crontab /etc/cron.d/* /etc/init.d/* /etc/systemd/system/*.service /etc/rc.local /etc/ld.so.preload; do if test -f "$f"; then cat -- "$f" || exit $?; fi; done"#)]{let (out,receipt)=capture("sh",&["-c",query])?;write(root.join(name),out)?;receipts.push(receipt);}
        }
    } else {return Err("transport must be local, adb or ssh for live collection".into());}
    write(root.join("collection.json"),Arr(receipts.clone()).string())?;Ok((root,receipts))
}

fn le16(b:&[u8],p:usize)->Result<usize>{Ok(u16::from_le_bytes(b.get(p..p+2).ok_or("Truncated u16")?.try_into().unwrap()) as usize)}
fn le32(b:&[u8],p:usize)->Result<usize>{Ok(u32::from_le_bytes(b.get(p..p+4).ok_or("Truncated u32")?.try_into().unwrap()) as usize)}
/// Read package members without extracting executable vendor code to disk.
pub(crate) fn members(b:&[u8])->Result<Vec<(String,Vec<u8>)>>{
    let end=(0..b.len().saturating_sub(21)).rev().find(|&p|b.get(p..p+4)==Some(b"PK\x05\x06")).ok_or("ZIP end directory absent")?;
    let count=le16(b,end+10)?;let mut p=le32(b,end+16)?;let mut out=Vec::new();
    for _ in 0..count {
        if b.get(p..p+4)!=Some(b"PK\x01\x02"){return Err("ZIP directory signature absent".into());}
        let flags=le16(b,p+8)?;let method=le16(b,p+10)?;let compressed=le32(b,p+20)?;let size=le32(b,p+24)?;let len=le16(b,p+28)?;let extra=le16(b,p+30)?;let comment=le16(b,p+32)?;let offset=le32(b,p+42)?;
        let name=String::from_utf8_lossy(b.get(p+46..p+46+len).ok_or("ZIP name truncated")?).to_string();
        if !name.ends_with('/') && flags&1==0 {
            if b.get(offset..offset+4)!=Some(b"PK\x03\x04"){return Err("ZIP local signature absent".into());}
            let start=offset+30+le16(b,offset+26)?+le16(b,offset+28)?;
            let data=b.get(start..start.checked_add(compressed).ok_or("ZIP length overflow")?).ok_or("ZIP data truncated")?;
            let data=match method{0=>data.to_vec(),8=>super::compression::inflate(data,size)?,_=>{p+=46+len+extra+comment;continue;}};
            if data.len()!=size{return Err(format!("{name}: ZIP member size mismatch"));}out.push((name,data));
        }
        p+=46+len+extra+comment;
    }Ok(out)
}
fn strings(b:&[u8])->String {
    let mut out=String::new();let mut start=0;
    for i in 0..=b.len(){if i==b.len()||!(b[i].is_ascii_graphic()||b[i]==b' '||b[i]==b'\t'){if i-start>=4{out.push_str(&String::from_utf8_lossy(&b[start..i]));out.push('\n');}start=i+1;}}
    // Android binary XML strings and Windows executables also carry UTF-16.
    for parity in 0..2 {let mut run=String::new();for pair in b.get(parity..).unwrap_or_default().chunks_exact(2){let c=u16::from_le_bytes([pair[0],pair[1]]);if (32..127).contains(&c){run.push(char::from_u32(c as u32).unwrap());}else{if run.len()>=4{out.push_str(&run);out.push('\n');}run.clear();}}if run.len()>=4{out.push_str(&run);out.push('\n');}}
    out
}
fn finding(file:&str,line:usize,quote:&str,kind:&str,why:&str,confidence:&str,sha:&str,removal:Json)->Json {obj(vec![("kind",s(kind)),("confidence",s(confidence)),("reason",s(why)),("evidence",obj(vec![("file",s(file)),("line",n(line)),("quote",s(quote)),("sha256",s(sha))])),("removal",removal)])}
fn removal(file:&str,package:&str,kind:&str)->Json{
    let commands=if !package.is_empty(){vec![format!("adb shell am force-stop {package}"),format!("adb shell pm disable-user --user 0 {package}"),format!("adb shell pm uninstall --user 0 {package}")]}
    else if file.contains("systemd")||file.ends_with(".service"){let unit=Path::new(file).file_name().unwrap_or_default().to_string_lossy();vec![format!("systemctl disable --now '{unit}'"),format!("mv '{file}' '{file}.quarantined'"),"systemctl daemon-reload".into()]}
    else if file.contains("cron")||file.contains("init")||file.contains("rc.local") {vec![format!("cp -p '{file}' '{file}.before-removal'"),format!("Edit '{file}' to remove the cited persistence command, stop its process, then reboot and repeat census")]}
    else {vec![format!("Identify the owning process/package from {file}; disable its startup entry and remove its installed payload; repeat census")]};
    obj(vec![("commands",Arr(commands.iter().map(|c|s(c)).collect())),("effects",s(if !package.is_empty(){"Per-user disable/uninstall preserves the factory APK; a privileged preinstalled payload may return after reset or OTA. Back up application data first. Firmware persistence requires replacing the affected firmware with a verified owner-selected image."}else{"Back up the cited artifact, remove its startup mechanism and payload, then retest the same evidence."})),("verify",s(&format!("Repeat software/process/listener/persistence census and check that the {kind} evidence no longer exists"))),("restore",s(if !package.is_empty(){"pm enable PACKAGE; cmd package install-existing --user 0 PACKAGE"}else{"Restore the backed-up startup artifact or quarantined unit"}))])
}
fn inspect_file(file:&str,bytes:&[u8],package:&str,inventory:&mut Vec<Json>,findings:&mut Vec<Json>){
    let sha=digest(bytes);let plain=std::str::from_utf8(bytes).map(str::to_string).unwrap_or_else(|_|strings(bytes));
    inventory.push(obj(vec![("file",s(file)),("bytes",n(bytes.len())),("sha256",s(&sha)),("package",s(package)),("kind",s(if bytes.starts_with(b"dex\n"){"DEX"}else if bytes.starts_with(b"MZ"){"PE"}else if bytes.starts_with(b"\x7fELF"){"ELF"}else{"configuration or software artifact"}))]));
    for (ln,line) in plain.lines().enumerate(){let lower=line.to_ascii_lowercase();let mut reasons=Vec::new();
        if ["/dev/tcp/","nc -e ","netcat -e ","busybox nc ","telnetd -l /bin/sh","telnetd -l /system/bin/sh","socat tcp-listen:","socat exec:","cmd.exe /c powershell"].iter().any(|v|lower.contains(v)){reasons.push(("remote command channel","Command exposes or connects a shell; correlate listener/process and startup evidence","high"));}
        if lower.contains("ro.adb.secure=0")||lower.contains("ro.secure=0")||lower.contains("service.adb.tcp.port=5555")||lower.contains("persist.adb.tcp.port=5555"){reasons.push(("debug access exposure","Firmware enables privileged or network debugging; check authentication and listener reachability","medium"));}
        if (lower.contains("curl ")||lower.contains("wget "))&&(lower.contains("| sh")||lower.contains("|sh")||lower.contains("| bash")){reasons.push(("downloaded command execution","Startup downloads and executes remote commands without inspecting the fetched program","high"));}
        if ["doubleclick.net","app-measurement.com","ads.mopub.com","adservice.google.","applovin.com","unityads.","startapp.com","adcolony.com","umeng.com","facebook.com/tr"].iter().any(|v|lower.contains(v)){reasons.push(("advertising or tracking component","Artifact references an advertising/telemetry endpoint; evaluate against desired device behavior, permissions and recorded traffic","medium"));}
        if lower.contains("ld_preload=") || (file.ends_with("ld.so.preload")&&!line.trim().is_empty()) {reasons.push(("library injection persistence","Configured preloaded library executes inside other processes; inspect the library and its package ownership","medium"));}
        if lower.contains("powershell")&&(lower.contains("-enc ")||lower.contains("-encodedcommand ")){reasons.push(("encoded startup command","Encoded PowerShell payload needs decoding and correlation with startup ownership","medium"));}
        for (kind,why,confidence) in reasons {findings.push(finding(file,ln+1,line,kind,why,confidence,&sha,removal(file,package,kind)));}
    }
}
pub fn inspect(a:&Json)->Result<Json>{
    let transport=text(a,"transport");let supplied=text(a,"path");
    if supplied.is_empty(){
        let need=match &*transport{
            "" | "dump" => "the existing dump directory to scan",
            "local" => "an output directory for the files collected from this device",
            "adb" => "an output directory for the files collected from the device, and serial when more than one device is attached",
            "ssh" => "an output directory for the files collected from the device, and target naming the device host",
            other => return Err(format!("inspect_owned_software: unknown transport {other}; use dump, local, adb or ssh")),
        };
        return Err(format!("inspect_owned_software: set path to {need}"));
    }
    let (root,receipts)=if transport.is_empty()||transport=="dump"{(PathBuf::from(supplied),vec![])}else{collect(a)?};
    let mut findings=Vec::new();let mut diagnostics=Vec::new();
    let paths=files(&root)?;
    // Every artifact of the collection is inventoried. The scan runs on several cores and the
    // rows are merged back in path order, so the census is reproducible on any machine.
    let lanes=std::thread::available_parallelism().map(|n|n.get().clamp(1,8)).unwrap_or(1);
    let next=std::sync::atomic::AtomicUsize::new(0);
    let rows=std::sync::Mutex::new(Vec::<(usize,Vec<Json>,Vec<Json>,Vec<String>)>::new());
    std::thread::scope(|scope|{
        for _ in 0..lanes{
            let (paths,next,rows)=(&paths,&next,&rows);
            scope.spawn(move||loop{
                let index=next.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                let Some(path)=paths.get(index)else{break;};
                let (mut inventory,mut findings,mut errors)=(Vec::new(),Vec::new(),Vec::new());
                match read(path){
                    Ok(bytes)=>{
                        let name=path.to_string_lossy();
                        let package=if path.extension().is_some_and(|e|e=="apk"){path.file_stem().unwrap_or_default().to_string_lossy().to_string()}else{String::new()};
                        if bytes.starts_with(b"PK\x03\x04"){match members(&bytes){Ok(members)=>{for (member,data) in members{inspect_file(&format!("{name}!{member}"),&data,&package,&mut inventory,&mut findings);}},Err(e)=>errors.push(format!("{name}: {e}"))};}
                        inspect_file(&name,&bytes,&package,&mut inventory,&mut findings);
                    },
                    Err(e)=>errors.push(e),
                }
                rows.lock().unwrap().push((index,inventory,findings,errors));
            });
        }
    });
    let mut merged=rows.into_inner().map_err(|e|format!("Census scan thread: {e}"))?;
    merged.sort_by_key(|(index,_,_,_)|*index);
    let mut inventory=Vec::new();let mut kinds=BTreeMap::<String,u64>::new();
    for (_,rows,found,errors) in merged{inventory.extend(rows);findings.extend(found);diagnostics.extend(errors.into_iter().map(|e|s(&e)));}
    for row in &inventory{kinds.entry(text(row,"kind").to_string()).and_modify(|v|*v+=1).or_insert(1);}
    findings.sort_by(|x,y|(text(x,"kind").to_string(),text(get(x,"evidence"),"file").to_string(),num(get(x,"evidence"),"line")).cmp(&(text(y,"kind").to_string(),text(get(y,"evidence"),"file").to_string(),num(get(y,"evidence"),"line"))));
    findings.dedup_by(|x,y|text(x,"kind")==text(y,"kind")&&text(get(x,"evidence"),"file")==text(get(y,"evidence"),"file")&&num(get(x,"evidence"),"line")==num(get(y,"evidence"),"line")&&text(get(x,"evidence"),"quote")==text(get(y,"evidence"),"quote"));
    let inventory_path=stream(&root.join("inventory.jsonl"),&inventory)?;
    let findings_path=stream(&root.join("findings.jsonl"),&findings)?;
    // The response carries one row per (indicator, artifact) with its evidence count; every
    // individual finding stays in findings_path, so nothing is dropped from the record.
    let finding_count=findings.len();
    let mut groups:BTreeMap<(String,String),(u64,Json)>=BTreeMap::new();
    for f in &findings{
        let owner=text(get(f,"evidence"),"file").split('!').next().unwrap_or("").to_string();
        let entry=groups.entry((text(f,"kind").to_string(),owner)).or_insert((0,f.clone()));entry.0+=1;
    }
    let ports=port_evidence(&root)?;
    let ports_path=stream(&root.join("ports.jsonl"),&ports)?;
    let listening:Vec<Json>=ports.iter().filter(|p|text(p,"file").ends_with("listeners.txt")).cloned().collect();
    let changes=if matches!(text(a,"action"),"remove"|"disable"|"quarantine"|"enable"){remediate(a,&root,&findings)?}else{vec![]};
    let after=if !changes.is_empty(){let mut next=a.clone();if let Obj(o)=&mut next{o.insert("action".into(),s("inspect"));if text(a,"transport")!="dump" && !text(a,"transport").is_empty(){o.insert("path".into(),s(&root.with_extension("after").to_string_lossy()));}}inspect(&next)?}else{Null};
    Ok(obj(vec![("root",s(&root.to_string_lossy())),("collection",Arr(receipts)),("inventory_count",n(inventory.len())),("inventory_kinds",Arr(kinds.into_iter().map(|(k,v)|obj(vec![("kind",s(&k)),("artifacts",n(v))])).collect())),("inventory_path",s(&inventory_path)),("finding_count",n(finding_count)),("findings",Arr(groups.into_iter().map(|((kind,artifact),(count,example))|obj(vec![("kind",s(&kind)),("artifact",s(&artifact)),("evidence_count",n(count)),("confidence",get(&example,"confidence").clone()),("reason",get(&example,"reason").clone()),("evidence",get(&example,"evidence").clone()),("removal",get(&example,"removal").clone())])).collect())),("findings_path",s(&findings_path)),("port_evidence_count",n(ports.len())),("port_evidence_path",s(&ports_path)),("listeners",Arr(listening)),("changes",Arr(changes)),("after",after),("diagnostics",Arr(diagnostics)),("conclusion",s("Artifact indicators are findings, not a verdict that every advertising SDK is unwanted. Every inventoried artifact is recorded in inventory_path, every finding in findings_path and every port line in port_evidence_path; findings reports one row per indicator and artifact with its evidence count. Changes use discovered packages or persistence artifacts and include execution receipts and a fresh census. No package-name input is required."))]))
}
/// Write the complete census detail to disk so the response stays readable at any collection size.
fn stream(path:&Path,rows:&[Json])->Result<String>{
    let mut file=std::fs::File::create(path).map_err(|e|format!("{}: {e}",path.display()))?;
    let mut writer=std::io::BufWriter::new(&mut file);
    use std::io::Write;
    for row in rows{writer.write_all(row.string().as_bytes()).and_then(|_|writer.write_all(b"\n")).map_err(|e|format!("{}: {e}",path.display()))?;}
    writer.flush().map_err(|e|format!("{}: {e}",path.display()))?;
    Ok(path.to_string_lossy().to_string())
}

fn shell_quote(v:&str)->String{format!("'{}'",v.replace('\'',"'\\''"))}
/// Correlate a cited persistence or startup line to a live process and service on this machine.
/// The identifiers come from the collected census, never from a name the caller typed.
fn local_targets(root:&Path,quote:&str)->(Vec<String>,Vec<String>){
    let mut pids=Vec::new();let mut services=Vec::new();
    // Windows process records arrive as JSON, so a cited command line carries escaped quotes and
    // doubled path separators. Only those escapes are undone; a lone backslash before a name stays
    // part of the path.
    let mut clean=String::new();let mut at=quote.chars().peekable();
    while let Some(c)=at.next(){
        if c=='\\'{match at.peek(){Some(&'\\')=>{at.next();clean.push('\\');},Some(&'"')=>{at.next();clean.push('"');},_=>clean.push('\\')}}else{clean.push(c)}
    }
    let tokens:Vec<String>=clean.split_whitespace().filter(|t|t.len()>=5&&t.contains('.')&&t.chars().all(|c|!c.is_control())).map(|t|t.trim_matches('"').trim_matches('\'').to_string()).collect();
    if let Ok(body)=std::fs::read_to_string(root.join("processes.txt")){
        match super::parse(&body){
            Ok(parsed)=>{
                let rows=if let Arr(a)=parsed{a.clone()}else{vec![parsed]};
                for r in rows{
                    let pid=match get(&r,"ProcessId"){Num(v)=>v.clone(),_=>String::new()};
                    if pid.is_empty(){continue;}
                    let path=text(&r,"ExecutablePath");let command=text(&r,"CommandLine");
                    let hit=tokens.iter().any(|t|path.eq_ignore_ascii_case(t)||command.to_ascii_lowercase().contains(&t.to_ascii_lowercase())||path.to_ascii_lowercase().ends_with(&t.to_ascii_lowercase()));
                    if hit{pids.push(pid);}
                }
            },
            Err(_)=>for line in body.lines().skip(1){
                let cols:Vec<_>=line.split_whitespace().collect();
                if cols.len()>=11 && tokens.iter().any(|t|cols[10..].join(" ").to_ascii_lowercase().contains(&t.to_ascii_lowercase())) && cols[1].parse::<u32>().is_ok(){pids.push(cols[1].to_string());}
            },
        }
    }
    if let Ok(body)=std::fs::read_to_string(root.join("persistence.txt")){
        let mut name=String::new();
        for line in body.lines(){
            let value=line.split_once(':').map(|(_,v)|v.trim()).unwrap_or("").to_string();
            if line.trim_start().starts_with("Name")&&!line.to_ascii_lowercase().contains("taskname"){name=value;}
            else if line.to_ascii_lowercase().contains("pathname")&&tokens.iter().any(|t|value.eq_ignore_ascii_case(t)||value.to_ascii_lowercase().contains(&t.to_ascii_lowercase()))&&!name.is_empty(){services.push(name.clone());}
        }
    }
    pids.sort();pids.dedup();services.sort();services.dedup();(pids,services)
}
fn port_evidence(root:&Path)->Result<Vec<Json>>{
    let mut rows=Vec::new();
    // Only the collected listener/process/network/firmware records carry port evidence. Package
    // payloads are scanned as software; their names can contain "network" without being ports.
    for file in files(root)? {
        let name=file.file_name().unwrap_or_default().to_string_lossy().to_string();
        if !["listeners.txt","network.txt","processes.txt","firmware.txt"].iter().any(|v|name==*v){continue;}
        let bytes=read(&file)?;let body=String::from_utf8_lossy(&bytes);
        for (line,quote) in body.lines().enumerate(){if quote.contains(':')||quote.contains("tcp.port") {rows.push(obj(vec![("file",s(&file.to_string_lossy())),("line",n(line+1)),("quote",s(&quote.chars().take(400).collect::<String>())),("sha256",s(&digest(&bytes)))]));}}
    }Ok(rows)
}

fn remediate(a:&Json,root:&Path,findings:&[Json])->Result<Vec<Json>>{
    let transport=text(a,"transport");let mut changed=std::collections::BTreeSet::new();let mut receipts=Vec::new();
    // `select` narrows which discovered artifacts are acted on. It matches the evidence path the
    // census already reported, so the caller never has to name a package to change a device.
    let select=text(a,"select").to_string();
    for f in findings {
        let ev=get(f,"evidence");let cited=text(ev,"file");let artifact=cited.split('!').next().unwrap_or(cited);let path=Path::new(artifact);
        if !select.is_empty() && !cited.contains(select.as_str()){continue;}
        let package=if path.extension().is_some_and(|e|e=="apk"){path.file_stem().unwrap_or_default().to_string_lossy().to_string()}else{String::new()};
        if transport=="adb" && !package.is_empty(){
            if !changed.insert(package.clone()){continue;}let serial=text(a,"serial");let mut prefix=Vec::new();if !serial.is_empty(){prefix.extend(["-s",serial]);}
            let query=match text(a,"action"){"remove"=>format!("am force-stop {package}; pm uninstall --user 0 {package}"),"enable"=>format!("pm enable {package}; cmd package install-existing {package}"),_=>format!("am force-stop {package}; pm disable-user --user 0 {package}")};
            let mut args=prefix.clone();args.extend(["shell",&query]);let (stdout,r)=command("adb",&args)?;
            let verify=format!("pm list packages --user 0 {package}; pm list packages -d --user 0 {package}; pidof {package}");let mut args=prefix;args.extend(["shell",&verify]);let (check,vr)=command("adb",&args)?;
            receipts.push(obj(vec![("package",s(&package)),("evidence",ev.clone()),("execution",r),("stdout",s(&String::from_utf8_lossy(&stdout))),("verification",vr),("verification_stdout",s(&String::from_utf8_lossy(&check))),("restore",s(&format!("cmd package install-existing --user 0 {package}; pm enable {package}")))]));continue;
        }
        if transport=="local" {
            let (pids,services)=local_targets(root,&text(ev,"quote"));
            if pids.is_empty() && services.is_empty(){continue;}
            if !changed.insert(cited.to_string()){continue;}
            let mut steps=Vec::new();
            #[cfg(windows)] {
                for pid in &pids{
                    let (out,r)=command("taskkill",&["/PID",pid,"/T","/F"])?;
                    let (check,vr)=command("tasklist",&["/FI",&format!("PID eq {pid}"),"/NH"])?;
                    steps.push(obj(vec![("kind",s("process")),("id",s(pid)),("execution",r),("stdout",s(&String::from_utf8_lossy(&out))),("verification",vr),("verification_stdout",s(&String::from_utf8_lossy(&check)))]));
                }
                for service in &services{
                    let (out,r)=command("sc",&["stop",service])?;
                    let (out2,r2)=command("sc",&["config",service,"start=","disabled"])?;
                    let (check,vr)=command("sc",&["query",service])?;
                    steps.push(obj(vec![("kind",s("service")),("id",s(service)),("stop",r),("stop_stdout",s(&String::from_utf8_lossy(&out))),("disable",r2),("disable_stdout",s(&String::from_utf8_lossy(&out2))),("verification",vr),("verification_stdout",s(&String::from_utf8_lossy(&check)))]));
                }
            }
            #[cfg(not(windows))] {
                for pid in &pids{
                    let (out,r)=command("kill",&["-15",pid])?;
                    let (check,vr)=command("sh",&["-c",&format!("kill -0 {pid} 2>&1; echo exit=$?")])?;
                    steps.push(obj(vec![("kind",s("process")),("id",s(pid)),("execution",r),("stdout",s(&String::from_utf8_lossy(&out))),("verification",vr),("verification_stdout",s(&String::from_utf8_lossy(&check)))]));
                }
                for service in &services{
                    let (out,r)=command("systemctl",&["disable","--now",service])?;
                    let (check,vr)=command("systemctl",&["is-enabled",service])?;
                    steps.push(obj(vec![("kind",s("service")),("id",s(service)),("execution",r),("stdout",s(&String::from_utf8_lossy(&out))),("verification",vr),("verification_stdout",s(&String::from_utf8_lossy(&check)))]));
                }
            }
            receipts.push(obj(vec![("transport",s("local")),("evidence",ev.clone()),("processes",Arr(pids.iter().map(|v|s(v)).collect())),("services",Arr(services.iter().map(|v|s(v)).collect())),("steps",Arr(steps)),("restore",s("Start the stopped service with its previous start mode and relaunch the stopped process from its recorded path; a permanent removal also deletes the cited startup entry"))]));
            continue;
        }
        // Dump paths refer to actual extracted filesystem artifacts, never shell text.
        if transport.is_empty()||transport=="dump" {
            if artifact!=cited && package.is_empty(){continue;}if !changed.insert(artifact.to_string()){continue;}
            let bytes=read(path)?;let backup=root.with_extension("quarantine");std::fs::create_dir_all(&backup).map_err(|e|e.to_string())?;
            let dest=backup.join(format!("{}-{}",digest(&bytes),path.file_name().unwrap_or_default().to_string_lossy()));write(&dest,&bytes)?;
            let startup=artifact.contains("cron")||artifact.contains("init")||artifact.ends_with(".service")||artifact.ends_with("rc.local")||artifact.ends_with("ld.so.preload");
            if startup && artifact==cited {
                let original=std::str::from_utf8(&bytes).map_err(|e|e.to_string())?;let quotes:Vec<_>=findings.iter().filter(|f|text(get(f,"evidence"),"file")==cited).map(|f|text(get(f,"evidence"),"quote")).collect();
                let mut edited=String::new();for line in original.lines(){if !quotes.contains(&line){edited.push_str(line);edited.push('\n');}}write(path,edited)?;
            }else{std::fs::remove_file(path).map_err(|e|e.to_string())?;}
            receipts.push(obj(vec![("artifact",s(artifact)),("before_sha256",s(&digest(&bytes))),("backup",s(&dest.to_string_lossy())),("exists_after",Bool(path.exists())),("after_sha256",if path.exists(){s(&digest(&read(path)?))}else{Null}),("evidence",ev.clone())]));
        }else if transport=="ssh" {
            if let Ok(relative)=path.strip_prefix(root.join("filesystem")) {
                if !changed.insert(artifact.to_string()){continue;}let remote=format!("/{}",relative.to_string_lossy().replace('\\',"/"));let bytes=read(path)?;let original=std::str::from_utf8(&bytes).map_err(|e|e.to_string())?;
                let quotes:Vec<_>=findings.iter().filter(|f|text(get(f,"evidence"),"file")==cited).map(|f|text(get(f,"evidence"),"quote")).collect();
                let edited=original.lines().filter(|line|!quotes.contains(line)).collect::<Vec<_>>().join("\n")+"\n";
                let stop=if remote.ends_with(".service"){format!("systemctl disable --now {}; ",shell_quote(path.file_name().unwrap_or_default().to_string_lossy().as_ref()))}else{String::new()};
                let query=format!("cp -p -- {0} {1} && {stop}printf '%s' {2} > {0}; systemctl daemon-reload 2>/dev/null; cat -- {0}; ss -lntup 2>/dev/null",shell_quote(&remote),shell_quote(&format!("{remote}.rllm-backup")),shell_quote(&edited));
                let (out,r)=command("ssh",&["--",text(a,"target"),&query])?;receipts.push(obj(vec![("remote_artifact",s(&remote)),("before_sha256",s(&digest(&bytes))),("execution",r),("verification_stdout",s(&String::from_utf8_lossy(&out))),("evidence",ev.clone())]));continue;
            }
            // Collection retains full remote paths in persistence records. A remedy is derived
            // from the cited unit/cron command, and errors remain part of its receipt.
            let quote=text(ev,"quote");if !changed.insert(quote.to_string()){continue;}
            let unit=quote.split_whitespace().find(|x|x.ends_with(".service"));
            if let Some(unit)=unit{let query=format!("systemctl disable --now {0}; systemctl is-active {0}; systemctl is-enabled {0}",shell_quote(unit));let (out,r)=command("ssh",&["--",text(a,"target"),&query])?;receipts.push(obj(vec![("unit",s(unit)),("execution",r),("stdout",s(&String::from_utf8_lossy(&out))),("evidence",ev.clone())]));}
        }
    }Ok(receipts)
}
