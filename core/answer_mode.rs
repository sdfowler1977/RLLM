//! User-selected answer depth, conservative automatic routing, and local clock answers.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode { Adaptive, Direct, Lookup, Investigate }

impl Mode {
 pub(super) fn key(self)->&'static str{match self{
  Self::Adaptive=>"auto",Self::Direct=>"direct",Self::Lookup=>"lookup",Self::Investigate=>"investigate",
 }}
 fn from_key(value:&str)->Option<Self>{Some(match value{
  "auto"=>Self::Adaptive,"direct"=>Self::Direct,"lookup"=>Self::Lookup,"investigate"=>Self::Investigate,_=>return None,
 })}
 fn label(self)->&'static str{match self{
  Self::Adaptive=>"Auto",Self::Direct=>"Direct answer",Self::Lookup=>"Quick lookup",Self::Investigate=>"Investigation",
 }}
 pub(super) fn guidance(self)->&'static str{match self{
  Self::Adaptive=>"Choose the smallest useful response for this request. Answer familiar questions immediately. For a current fact, use a focused lookup and give the result first, with its source and date when relevant. Use investigation, workspace tools or delegation when the user asks for them or a problem needs them. For ordinary replies skip methodology, evidence IDs, observations-versus-interpretations headings and tool diagnostics.",
  Self::Direct=>"Answer the question directly in plain text. Lead with the answer. Keep routine answers short. This request uses no tools or investigation reports.",
  Self::Lookup=>"Quick lookup. Use only the permitted web tools and stop when you have the requested fact. Return the result first in one or two sentences, with the observation time or date and a source. Use a page only when the search results lack the answer. After an unavailable source, try another suitable alternative and keep going until the requested fact is verified. If an approach is blocked, replan with a different approach and keep going; stop only on verified success, a user cancel, or a genuine can't-continue error. Omit internal evidence IDs, tool logs and investigation headings.",
  Self::Investigate=>"Use the investigation workflow when the task needs it. Lead with the finding and include evidence, uncertainty and methods in proportion to the request.",
 }}
}

const MODES:[Mode;4]=[Mode::Adaptive,Mode::Direct,Mode::Lookup,Mode::Investigate];
fn preference(st:&Json)->Mode{Mode::from_key(&text(&chat(st),"answer_mode")).unwrap_or(Mode::Adaptive)}
pub(super) fn label(st:&Json)->&'static str{preference(st).label()}
pub(super) fn dialog(st:&Json)->Json{
 modal("Answer mode",vec![field_ui("current","Current mode",label(st),"readonly"),
  field_ui("description","Conversation preference","Auto chooses a direct reply, quick lookup, or investigation from the request. Pick a mode to set the default for new messages in this conversation.","readonly")],
  MODES.into_iter().map(|mode|button(mode.label(),&format!("answer_mode:{}",mode.key()))).collect())
}
pub(super) fn save(st:&mut Json,key:&str)->Result<()>{
 if boolean(st,"busy")||get(st,"task_run")!=&Null||get(st,"pending")!=&Null{return Err("Finish the current request before changing answer mode".into());}
 let mode=Mode::from_key(key).ok_or("Choose a supported answer mode")?;
 if chat(st)==Null{new_chat(st)?;}
 let mut current=chat(st);put(&mut current,"answer_mode",s(mode.key()));replace_chat(st,current);
 put(st,"dialog",Null);put(st,"notice",s(&format!("Answer mode set to {}",mode.label())));Ok(())
}

fn words(prompt:&str)->Vec<&str>{prompt.split(|c:char|!c.is_alphanumeric()).filter(|part|!part.is_empty()).collect()}

fn names_phone(parts: &[&str]) -> bool {
    parts.iter().any(|word| matches!(*word, "phone" | "flip" | "tailscale")
        || word.strip_prefix("flip").is_some_and(|suffix|
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())))
        || parts.windows(2).any(|pair| matches!(pair, ["android", "device"] | ["wireless", "debugging"]))
}

fn local_phone_ui_target(parts: &[&str]) -> bool {
    if parts.iter().any(|word| matches!(*word, "adb" | "tailscale" | "remote" | "shell" | "usb"))
        || parts.windows(2).any(|pair| matches!(pair,
            ["wireless", "debugging"] | ["other" | "another", "phone" | "flip" | "device"])) {
        return false;
    }
    parts.windows(2).any(|pair| matches!(pair, ["this" | "my", "phone"])) || !names_phone(parts)
}

fn requested_command<'a>(parts: &'a [&'a str]) -> &'a [&'a str] {
    let mut parts = parts;
    loop {
        parts = match parts {
            ["please" | "hey", rest @ ..] => rest,
            ["i" | "we", "want" | "need", "you", "to", rest @ ..] |
            ["want" | "need", "you", "to", rest @ ..] |
            ["i", "would", "like", "you", "to", rest @ ..] |
            ["can" | "could" | "would" | "will", "you", rest @ ..] => rest,
            _ => return parts,
        };
    }
}

fn phone_game_request(parts: &[&str], on_android: bool) -> bool {
    let command = requested_command(parts);
    if command.first().is_some_and(|word| matches!(*word, "how" | "what" | "why" | "when" | "where" | "who")) {
        return false;
    }
    let match_words = parts.iter().any(|word| matches!(*word, "game" | "match" | "polytopia" | "singleplayer"));
    let turn_action = match_words
        && (parts.contains(&"polytopia") || parts.iter().any(|word| matches!(*word, "saved" | "current")))
        && parts.iter().any(|word| matches!(*word, "continue" | "train" | "recruit" | "upgrade" | "spend" | "zoom" | "move" | "build"));
    let play = parts.contains(&"play") || turn_action
        || match_words && parts.iter().any(|word| matches!(*word, "resume" | "finish" | "win"));
    let audio_or_video = parts.iter().any(|word| matches!(*word, "song" | "music" | "playlist" | "podcast" | "video" | "movie"));
    let launch_and_play = matches!(command, ["open" | "launch" | "start", _, ..])
        && command.windows(2).any(|part| part == ["and", "play"]);
    let play_named = matches!(command, ["play", _, ..]);
    let other_target = parts.iter().any(|word| matches!(*word, "desktop" | "computer" | "laptop" | "file" | "folder" | "url" | "link"));
    play && (names_phone(parts) || on_android && !other_target && (match_words || launch_and_play || play_named))
        && (match_words || !audio_or_video)
}

fn phone_app_request(parts: &[&str], on_android: bool) -> bool {
    let target = names_phone(parts);
    let command = requested_command(parts);
    let launch = matches!(command, ["open" | "launch", _, ..]);
    let on_phone = parts.windows(3).any(|phrase|
        matches!(phrase, ["on" | "in", "this" | "my" | "the", "phone" | "flip"]));
    let desktop_target = parts.iter().any(|word| matches!(*word, "desktop" | "computer" | "laptop" | "file" | "folder" | "url" | "link"));
    let visible_screen = parts.windows(3).any(|phrase|
        matches!(phrase, ["on", "the" | "my" | "this", "screen"]));
    let app = parts.iter().any(|word| matches!(*word, "chrome" | "browser" | "calendar" | "notepad" | "notes" | "app" | "screen" | "game" | "polytopia"));
    let action = parts.iter().any(|word| matches!(*word,
        "connect" | "open" | "use" | "check" | "test" | "diagnose" | "debug" | "troubleshoot" |
        "search" | "look" | "find" | "write" | "save" | "add" | "enter" | "schedule" | "launch" | "play" |
        "read" | "explain" | "understand" | "see" | "say" | "help" | "access" | "sign" | "log"));
    phone_game_request(parts, on_android)
        || (on_android || target) && !desktop_target && (!named_app_target(parts).is_empty() || email_request(parts))
        || launch && (on_phone || (target || on_android) && !desktop_target)
        || on_android && visible_screen && matches!(command.first().copied(), Some("what" | "read" | "explain" | "help" | "tell"))
        || action && (on_phone || (target && app) || (target && parts.iter().any(|word|
        matches!(*word, "connect" | "check" | "diagnose" | "debug" | "troubleshoot"))) ||
        (on_android && app && (parts.contains(&"chrome") || parts.contains(&"polytopia") ||
            parts.windows(2).any(|pair| matches!(pair, ["my", "browser" | "calendar" | "notepad" | "notes" | "screen" | "app"])) ||
            (parts.contains(&"app") && parts.iter().any(|word| matches!(*word, "open" | "sign" | "log" | "access"))) ||
            parts.windows(3).any(|phrase| phrase == ["my", "google", "calendar"]))))
}
fn clock_kind(parts:&[&str])->Option<bool>{
 let parts=parts.strip_prefix(&["please"]).unwrap_or(parts);
 let parts=parts.strip_suffix(&["please"]).unwrap_or(parts);
 match parts{
  ["what","time","is","it"]|["what","is","the","time"]|["what","is","the","current","time"]|
  ["what","s","the","time"]|["tell","me","the","time"]|["current","time"]=>Some(false),
  ["what","is","the","date"]|["what","s","the","date"]|["what","is","today","s","date"]|
  ["what","s","today","s","date"]|["what","date","is","it"]|["today","s","date"]=>Some(true),
  _=>None,
 }
}
fn dow(parts:&[&str])->bool{parts.contains(&"djia")||parts.windows(2).any(|p|p==["dow","jones"]||p==["the","dow"])}
/// A request that names one of the REA tools compiled into this build must be
/// answered through the rea operation. The agent cannot reach an owned tool a
/// turn never offers, and a request that names a device or artifact tool is not
/// a plain question. The names are distinctive identifiers, so a match is exact.
fn owned_tool_named(lower:&str)->bool{
    crate::rea_owned::TOOLS.iter().any(|(name,_)| !name.is_empty() && lower.contains(name))
}
fn rea_question(parts:&[&str])->bool{
 let pair=|a:&str,b:&str| parts.windows(2).any(|p| p==[a,b]);
 let command=parts.strip_prefix(&["please"]).unwrap_or(parts);
 // Opt-outs and plain "what does … mean/stand for" questions are decided before
 // any adjacent use/run/using + rea pair, so "avoid using REA" and "what does
 // using REA mean?" do not take the REA route.
 if pair("no","rea")||pair("avoid","rea")||pair("without","rea")
  ||parts.windows(3).any(|p|matches!(p,["not"|"never"|"t"|"without"|"avoid"|"dont"|"no","use"|"run"|"using","rea"])){return false;}
 if matches!(command,["what","does",..,"mean"]|["what","does",..,"stand","for"]){return false;}
 if pair("use","rea")||pair("run","rea")||pair("using","rea"){return true;}
 if matches!(command,["reverse","engineer",..]|["disassemble"|"decompile",..]){return true;}
 // "how does ...", "please recreate ...", "give me a detailed ...", "create a plan ...",
 // and "recreate in a white room ..." route through REA for any subject, not only code.
 if pair("how","does")||matches!(command,["recreate",..]|["give","me","a","detailed",..]|["create","a","plan",..]){return true;}
 let artifact=|word:&str|matches!(word,"binary"|"executable"|"exe"|"dll"|"elf"|"macho"|"apk"|"firmware"|"bytecode"|"dex"|"smali"|"wasm"|"pe");
 let subject=parts.windows(2).any(|p| matches!(p[0],"this"|"that"|"my"|"our"|"attached"|"given")&&artifact(p[1]))
  ||parts.iter().any(|v|matches!(*v,"exe"|"dll"|"apk"|"dex"|"smali"|"wasm"));
 subject&&(pair("figure","out")||pair("reverse","engineer")||pair("white","room")
  ||matches!(command,["how","does"|"do"|"to",..]|["what","does",..])
  ||parts.iter().any(|v|matches!(*v,"disassemble"|"decompile")))
}
pub(super) fn local_media_request(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    let parts = words(&lower);
    let disc = parts.iter().any(|w| matches!(*w, "disc" | "disk" | "dvd" | "cd" | "cdrom"));
    let optical = parts.iter().any(|w| matches!(*w, "dvd" | "cd" | "cdrom" | "optical" | "dicom" | "mri" | "disc"));
    let local = parts.iter().any(|w| matches!(*w, "my" | "our" | "this" | "inserted" | "mounted" | "drive"));
    let cmd = requested_command(&parts);
    let action = matches!(cmd.first(), Some(&("find" | "locate" | "list" | "inspect" | "evaluate" | "review" | "read" | "open" | "look" | "check" | "scan" | "analyze" | "analyse" | "examine")))
        || matches!(cmd, ["what", "is" | "s", "on", ..] | ["what", "files", "are", "on", ..] | ["did", "you", "evaluate" | "inspect" | "find" | "review", ..]);
    if parts.windows(2).any(|pair| matches!(pair, ["how", "to"] | ["do", "not"] | ["don", "t"])) { return false; }
    let external = parts.windows(2).any(|pair| matches!(pair,
        ["external" | "usb" | "removable" | "flash" | "thumb", "drive" | "disk" | "stick" | "storage"]));
    let explicit = !parts.iter().any(|word| matches!(*word, "online" | "buy" | "recommend" | "recommendations"));
    explicit && action && ((disc && optical && local) || external && local)
}

fn classify(prompt:&str,attachments:bool)->Mode{
 let lower=prompt.to_lowercase();let parts=words(&lower);
 if attachments{return if rea_question(&parts)||owned_tool_named(&lower)||crate::artex::goal_open(){Mode::Investigate}else{Mode::Adaptive};}
 let command=parts.strip_prefix(&["please"]).unwrap_or(&parts);
 if matches!(command,["investigate"|"diagnose"|"debug"|"troubleshoot",..]|["reverse","engineer",..]|
  ["find","the","root","cause",..]|["figure","out","why",..]|["use"|"run","rea",..]){return Mode::Investigate;}
 if rea_question(&parts)||owned_tool_named(&lower)||crate::artex::goal_open(){return Mode::Investigate;}
 let current=parts.iter().any(|v|matches!(*v,"current"|"currently"|"today"|"latest"|"now"|"doing"|"trading"|"close"|"closed"|"quote"));
 let question=matches!(command,["what","is"|"s"|"are",..]|["how","is"|"s"|"are",..]);
 let search_directive=question && (parts.windows(3).any(|p|p==["search","the","web"]||p==["search","the","internet"])
     ||parts.windows(2).any(|p|p==["search","online"]||p==["look","online"]));
 let implied_current=question&&parts.len()<=10&&parts.iter().any(|word|matches!(*word,"score"|"worth"|"trading"));

 if search_directive||implied_current||(dow(&parts)&&current&&parts.len()<=18&&!parts.contains(&"why"))
    || matches!(command,["quick","lookup",..]|["quickly","look","up",..]|["what","time","is","it","in",..])
    || (current&&parts.len()<=14&&parts.iter().any(|v|matches!(*v,"weather"|"temperature"|"score"|"forecast"|"exchange"|"stock"))){
  return Mode::Lookup;
 }
 let one_question=!lower.trim_end_matches(|c:char|c.is_whitespace()||matches!(c,'?'|'!'|'.')).contains(['?','!','.',';','\n']);
 let simple_definition=one_question&&(matches!(command,["what","is"|"s",term @ ..]
    if (1..=5).contains(&term.len())&&!term.iter().any(|word|matches!(*word,
       "this"|"that"|"these"|"those"|"my"|"our"|"your"|"in"|"on"|"from"|"at"|"here"|
       "file"|"link"|"current"|"latest"|"today"|"new"|"price"|"population"|"weather"|"stock"|"next"|"last"|"worth"|"score")))
    || matches!(command,["what","is"|"s","this"|"that",word] if !matches!(*word,
       "file"|"link"|"one"|"thing"|"app"|"program"|"code"|"error"|"bug"|"issue"|"problem"|"here"|
       "binary"|"executable"|"exe"|"dll"|"elf"|"apk"|"firmware"|"dex"|"smali"|"wasm"|"pe"|"macho"))
    || matches!(command,["what","does",term @ ..,"mean"] if (1..=4).contains(&term.len())
       && !term.iter().any(|word|matches!(*word,"this"|"that"|"these"|"those"|"my"|"our")))
    || matches!(command,["how","many","grams"|"milligrams"|"milliliters"|"centimeters","are","in","a"|"an","kilogram"|"gram"|"liter"|"meter"]));
 if clock_kind(&parts).is_some()||simple_definition
    || matches!(command,["hi"|"hello"|"hey"|"thanks"]|["thank","you"])
    || (matches!(command,["define",term] if !term.is_empty())){
  return Mode::Direct;
 }
 Mode::Adaptive
}
fn bound_turn(st:&Json)->&Json{
 let turn=get(st,"answer_turn");
 let origin=get(st,"harness_native_source");
 let source=get(origin,"id");
 let active=get(st,"active");
 if source==&Null||get(origin,"chat")!=active||get(turn,"chat")!=active||get(turn,"source")!=source{return &Null;}
 turn
}
pub(super) fn current(st:&Json)->Mode{
 if get(st,"task_run")!=&Null{return Mode::Investigate;}
 Mode::from_key(&text(bound_turn(st),"mode")).unwrap_or(Mode::Adaptive)
}
// Resolve the name in the opening instruction. The model still decides which
// action to take and handles the rest of a compound request.
fn launch_name(parts: &[&str]) -> String {
 let [ "open" | "launch" | "start", rest @ .. ] = requested_command(parts) else { return String::new() };
 let clause = rest.iter().position(|w| matches!(*w,"and"|"then")).unwrap_or(rest.len());
 let mut name = &rest[..clause];
 for suffix in [&["on","this","phone"][..], &["on","my","phone"]] {
     name = name.strip_suffix(suffix).unwrap_or(name);
 }
 name = name.strip_prefix(&["the"]).unwrap_or(name);
 name = name.strip_suffix(&["app"]).unwrap_or(name);
 name.join(" ")
}
fn named_app_target(parts: &[&str]) -> String {
 let command = requested_command(parts);
 if !matches!(command.first(),Some(&("add"|"create"|"compose"|"draft"|"schedule"|"set"|"put"|"write"|"enter"|"record"|"save"|"play"|"send"|"post"|"read"|"edit"|"update"|"move"|"show"))) { return String::new(); }
 for (i,word) in command.iter().enumerate().rev() {
     if !matches!(*word,"in"|"on"|"using"|"into"|"to") { continue; }
     if *word=="to" && email_request(parts) {continue;}
     let tail = &command[i+1..];
     let tail = tail.strip_prefix(&["my"]).or_else(||tail.strip_prefix(&["the"])).unwrap_or(tail);
     let end = tail.iter().position(|w| matches!(*w,"for"|"at"|"on"|"in"|"and"|"tomorrow"|"today"|"with")).unwrap_or(tail.len());
     let name = &tail[..end];
     if (1..=6).contains(&name.len()) && name.iter().all(|w| w.chars().any(char::is_alphabetic))
         && !matches!(name[0],"this"|"another"|"phone"|"device"|"web"|"internet"|"morning"|"evening") { return name.join(" "); }
 }
 String::new()
}
fn email_request(parts:&[&str])->bool {
 let cmd=requested_command(parts);
 matches!(cmd.first(),Some(&("send"|"compose"|"draft"|"write"|"create"|"email"))) &&
    (cmd.contains(&"email") || cmd.windows(2).any(|w|w==["e","mail"]))
}
fn only_launch_or_identify(parts: &[&str]) -> bool {
 let rest = requested_command(parts);
 let Some(i) = rest.iter().position(|w| matches!(*w,"and"|"then")) else { return true; };
 let report = &rest[i+1..];
 report.contains(&"foreground") && report.iter().all(|w| matches!(*w,
     "tell"|"me"|"which"|"what"|"app"|"application"|"is"|"in"|"the"|"foreground"|"confirm"|"report"|"its"|"name"|"now"|"currently"))
}
pub(super) fn capture(st:&mut Json,prompt:&str,inputs:&Json,attachments:bool){
 let selected=preference(st);
 let lower=prompt.to_lowercase();
 let parts=words(&lower);
 let phone=matches!(selected,Mode::Adaptive|Mode::Investigate)
     && phone_app_request(&parts,cfg!(target_os="android"));
 let launch = launch_name(&parts);
 let named = if launch.is_empty() { named_app_target(&parts) } else { launch.clone() };
 let event = if phone && named.split_whitespace().any(|w| w=="calendar") {
     super::phone_calendar::draft(prompt, &named, |days| local_day(offset(inputs),-days).0)
 } else { Null };
 let mode=if get(st,"pending")!=&Null{Mode::Adaptive}
 else if selected==Mode::Adaptive&&!phone{classify(prompt,attachments)}else{selected};
 let rea=get(st,"pending")==&Null&&!matches!(mode,Mode::Direct|Mode::Lookup)&&(rea_question(&parts)||owned_tool_named(&lower)||crate::artex::goal_open());
 put(st,"answer_turn",obj(vec![("chat",get(st,"active").clone()),("source",get(get(st,"harness_native_source"),"id").clone()),
  ("mode",s(mode.key())),("offset_minutes",Num(offset(inputs).to_string())),("dow",Bool(mode==Mode::Lookup&&dow(&parts))),("rea",Bool(rea)),("phone_app",Bool(phone)),
  ("play_game",Bool(phone&&phone_game_request(&parts,cfg!(target_os="android")))),
  ("polytopia",Bool(parts.contains(&"polytopia"))),
  ("launch_name",s(&named)),("calendar_draft",event),("email_compose",Bool(email_request(&parts))),
  ("blank_email",Bool(email_request(&parts) && parts.contains(&"blank"))),
  ("launch_only",Bool(!launch.is_empty() && only_launch_or_identify(&parts))),("this_phone",Bool(local_phone_ui_target(&parts)))]));
}
pub(super) fn uses_phone_app(st:&Json)->bool{
 boolean(bound_turn(st),"phone_app")
}
pub(super) fn uses_this_phone_app(st:&Json)->bool{
 cfg!(target_os="android") && uses_phone_app(st) && boolean(bound_turn(st),"this_phone")
}
pub(super) fn plays_polytopia(st:&Json)->bool{
 plays_phone_game(st) && boolean(bound_turn(st),"polytopia")
}
pub(super) fn plays_phone_game(st:&Json)->bool{
 boolean(bound_turn(st),"play_game")
}
pub(super) fn take_phone_reply_recovery(st: &mut Json) -> bool {
    let turn = bound_turn(st);
    if !boolean(turn, "phone_app") {
        return false;
    }
    let mut turn = turn.clone();
    let step = number(st, "steps");
    if get(&turn, "phone_recovery_step") != &Null && number(&turn, "phone_recovery_step") == step {
        return false;
    }
    put(&mut turn, "phone_recovery_step", Num(step.to_string()));
    put(st, "answer_turn", turn);
    true
}
pub(super) fn uses_rea(st:&Json)->bool{
 get(st,"task_run")==&Null&&boolean(bound_turn(st),"rea")
}
pub(super) fn local_clock(st:&Json,prompt:&str,attachments:bool,inputs:&Json)->Option<String>{
 if attachments||!matches!(preference(st),Mode::Adaptive|Mode::Direct){return None;}
 let date_only=clock_kind(&words(&prompt.to_lowercase()))?;
 let offset=if matches!(get(inputs,"offset_minutes"),Num(_)){offset(inputs)}else{offset(get(st,"answer_turn"))};
 let (day,minutes)=local_day(offset,0);
 if date_only{return Some(format!("Today is {day}."));}
 let hour=minutes/60;
 let meridiem=if hour<12{"AM"}else{"PM"};
 Some(format!("It’s {}:{:02} {meridiem} {}.",(hour+11)%12+1,minutes%60,offset_label(offset)))
}
fn offset(v:&Json)->i64{
 match get(v,"offset_minutes"){Num(n)=>n.parse::<i64>().ok().filter(|n|(-840..=840).contains(n)).unwrap_or(0),_=>0}
}
fn offset_label(offset:i64)->String{
 if offset==0{return "UTC".into();}
 let minutes=offset.abs();
 format!("UTC{}{:02}:{:02}",if offset<0{"−"}else{"+"},minutes/60,minutes%60)
}
fn local_day(offset:i64,ago:i64)->(String,i64){
 let seconds=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64+offset*60-ago*86400;
 let (year,month,day)=civil_date(seconds.div_euclid(86400));
 (format!("{year:04}-{month:02}-{day:02}"),seconds.rem_euclid(86400)/60)
}
pub(super) fn lookup_context(st:&Json)->String{
 let turn=get(st,"answer_turn");
 let tz=offset(turn);
 let (today,minute)=local_day(tz,0);
 let mut result=format!("\nCurrent clock when preparing this lookup: {today} {:02}:{:02} {}. A source observation date is separate from the current date.",minute/60,minute%60,offset_label(tz));
 if boolean(turn,"dow"){
  result.push_str(" The DJIA index is distinct from the DIA ETF. Match the requested date and measure.");
  if latest_market_question(&harness_rules::native_source(st)){
   let (since,_)=local_day(tz,14);
   result.push_str(&format!(" Prefer a timestamped index value and move. If only the most recent daily close can be verified, label it as the close and include its date. A bounded FRED daily-close CSV is https://fred.stlouisfed.org/graph/fredgraph.csv?id=DJIA&cosd={since} . Read its last two numeric observations if useful. A page without an actual index value is insufficient."));
  }
 }
 result
}
fn valid_market_date(date:&str)->bool{
 if !date.bytes().all(|b|b.is_ascii_digit()||b==b'-'){return false;}
 let mut parts=date.split('-');
 let Some(year)=parts.next().filter(|v|v.len()==4).and_then(|v|v.parse::<u32>().ok())else{return false;};
 let Some(month)=parts.next().filter(|v|v.len()==2).and_then(|v|v.parse::<usize>().ok())else{return false;};
 let Some(day)=parts.next().filter(|v|v.len()==2).and_then(|v|v.parse::<u32>().ok())else{return false;};
 let february=if year%4==0&&(year%100!=0||year%400==0){29}else{28};
 let months=[31,february,31,30,31,30,31,31,30,31,30,31];
 parts.next().is_none()&&month>0&&months.get(month-1).is_some_and(|limit|(1..=*limit).contains(&day))
}
pub(super) fn native_started(st:&Json)->bool{current(st)==Mode::Lookup&&boolean(get(st,"answer_turn"),"native_started")}
pub(super) fn mark_native_started(st:&mut Json){
 if current(st)==Mode::Lookup{let mut turn=get(st,"answer_turn").clone();put(&mut turn,"native_started",Bool(true));put(st,"answer_turn",turn);}
}
fn latest_market_question(prompt:&str)->bool{
 let lower=prompt.to_lowercase();
 let parts=words(&lower);
 let parts=parts.strip_prefix(&["please"]).unwrap_or(&parts);
 let parts=parts.strip_suffix(&["please"]).unwrap_or(parts);
 let ["what"|"how","is"|"s"|"was",rest @ ..]=parts else{return false;};
 let rest=rest.strip_prefix(&["the"]).unwrap_or(rest);
 const NAMES:[&[&str];4]=[&["djia"],&["dow","jones","industrial","average"],&["dow","jones"],&["dow"]];
 if let Some(suffix)=NAMES.iter().find_map(|name|rest.strip_prefix(*name)){
  let suffix=suffix.strip_prefix(&["s"]).unwrap_or(suffix);
  return matches!(suffix,["doing"]|["doing","today"|"now"]|["last"|"latest","close"]|["current","level"]);
 }
 if let ["last"|"latest","close","for"|"of",index @ ..]=rest{
  return NAMES.contains(&index.strip_prefix(&["the"]).unwrap_or(index));
 }
 false
}
pub(super) fn market_close(st:&Json,context:&Json,output:&str)->Option<String>{
 if current(st)!=Mode::Lookup||!boolean(get(st,"answer_turn"),"dow"){return None;}
 if !latest_market_question(&harness_rules::native_source(st)){return None;}
 let url=network::url(&text(context,"source"),false).ok()?;
 let (path,query)=url.path.split_once('?')?;
 if url.host!="fred.stlouisfed.org"||url.port!=443||path!="/graph/fredgraph.csv"||!query.split('&').any(|field|field=="id=DJIA"){return None;}
 let mut lines=output.lines().skip_while(|line|line.trim()!="observation_date,DJIA");
 lines.next()?;
 let mut latest=None;
 let mut previous=None;
 let mut prior_date="";
 let (today,_)=local_day(offset(get(st,"answer_turn")),0);
 let (earliest,_)=local_day(offset(get(st,"answer_turn")),14);
 for line in lines.take(32){
  let Some((date,value))=line.trim().split_once(',')else{break;};
  if !valid_market_date(date)||date<=prior_date||date>today.as_str(){return None;}
  prior_date=date;
  if value=="."||value.is_empty(){continue;}
  let level=value.parse::<f64>().ok().filter(|v|v.is_finite()&&*v>0.0&&*v<1e7)?;
  previous=latest;latest=Some((date,level));
 }
 let (date,level)=latest.filter(|(date,_)|*date>=earliest.as_str())?;
 let move_text=previous.map(|(_,prior)|format!(", {:+.2}% from the previous close",100.0*(level-prior)/prior)).unwrap_or_default();
 Some(format!("The DJIA closed at {level:.2} on {date}{move_text} (FRED daily close)."))
}
pub(super) fn project_lightweight(st:&Json,messages:&mut Vec<Json>){
 let mode=current(st);
 if !matches!(mode,Mode::Direct|Mode::Lookup){return;}
 let native=get(get(st,"answer_turn"),"source");
 let mut in_turn=false;
 messages.retain(|message|{
  if native!=&Null&&get(message,"harness_user_id")==native{in_turn=true;}
  in_turn||(!boolean(message,"harness_outcome")&&text(message,"web_result_label").is_empty())
 });
 if mode!=Mode::Lookup{return;}
 for message in messages{
  if text(message,"web_result_label").is_empty(){continue;}
  let body=text(message,"content");
  if body.len()<=12288{continue;}
  let mut end=12288;
  while !body.is_char_boundary(end){end-=1;}
  put(message,"content",s(&format!("{}\n[Additional source details are available in conversation history.]",&body[..end])));
 }
}
pub(super) fn permits(st:&Json,tool:&str,args:&Json)->bool{
 if tool=="agent_mode" || tool==interrupt_steer::TOOL || work_trace::known(tool) || tool==tool_job::TOOL || tool==cold_digest::TOOL { return true; }
 if plays_phone_game(st) {
  return matches!(tool, "device_shell_connect" | "device_shell_status" | "device_shell_close"
      | "device_phone" | "web_search" | "web_read" | "skill_library" | "hypotheses" | "observations");
 }
 match current(st){
  Mode::Direct=>false,
  Mode::Lookup=>tool=="web_search"||(tool=="web_read"&&get(args,"capture")==&Null&&page_program::enabled(args)==Ok(false)),
  _=>true,
 }
}

#[cfg(test)]
static ROUTE_TEST_LOCK:std::sync::Mutex<()>=std::sync::Mutex::new(());
#[cfg(test)]
mod phone_request_tests {
    use super::*;

    #[test]
    fn launch_lookup_uses_the_user_requested_name() {
        assert_eq!(launch_name(&words("open the calculator app on this phone and tell me which app is in the foreground")), "calculator");
        assert_eq!(launch_name(&words("please launch samsung notes on my phone")), "samsung notes");
        assert_eq!(launch_name(&words("how do i open calculator")), "");
        assert_ne!(launch_name(&words("open calculator if maps is closed")), "calculator");
        let report = words("open the clock app and tell me which app is in the foreground");
        assert!(only_launch_or_identify(&report));
        let compound = words("launch clock and set a timer");
        assert_eq!(launch_name(&compound), "clock");
        assert!(!only_launch_or_identify(&compound));
    }

    #[test]
    fn an_action_in_a_named_app_uses_phone_tools_without_a_phone_keyword() {
        let command = words("add the entry appointment at 1 pm on google calendar for tomorrow");
        assert!(phone_app_request(&command,true));
        assert_eq!(named_app_target(&command),"google calendar");
        assert_eq!(named_app_target(&words("write the address in samsung notes")),"samsung notes");
        assert!(named_app_target(&words("how do i add an event on google calendar")).is_empty());
    }

    #[test]
    fn local_media_discovery_recognizes_requests_without_a_path() {
        for prompt in ["Can you evaluate my MRI DVD?", "Look for my external USB drive",
                       "Find the inserted disc", "Did you inspect my DVD?"] {
            assert!(local_media_request(prompt), "{prompt}");
        }
        for prompt in ["What is a DVD?", "Find a DVD for me to buy online",
                       "How do I read my disc?", "Do not open my USB drive"] {
            assert!(!local_media_request(prompt), "{prompt}");
        }
    }

    #[test]
    fn local_ui_respects_explicit_debugging_or_remote_targets() {
        for prompt in ["open my calendar", "read the screen on my phone", "open calculator on this phone"] {
            assert!(local_phone_ui_target(&words(prompt)), "{prompt}");
        }
        for prompt in ["open the app on my other phone", "connect to my phone over tailscale",
                       "open a shell on this phone", "connect with wireless debugging"] {
            assert!(!local_phone_ui_target(&words(prompt)), "{prompt}");
        }
    }

    #[test]
    fn natural_app_requests_keep_phone_tools_available() {
        let _lock=ROUTE_TEST_LOCK.lock().unwrap();
        for (prompt, on_android) in [
            ("on this phone please open chrome and look up the price", true),
            ("test my browser and find out why this is failing", true),
            ("write this down in my notepad", true),
            ("enter this onto my google calendar", true),
            ("what does my screen say", true),
            ("what is on the screen", true),
            ("open calculator", true),
            ("launch the weather program on this phone", false),
            ("open the camera on my flip7", false),
            ("help me use the calculator on this phone", true),
            ("help me log into the banking app", true),
            ("add this date to the calendar on my phone", false),
            ("open chrome on the flip7 and search for the price", false),
            ("connect to my android device over wireless debugging", false),
        ] {
            assert!(phone_app_request(&words(prompt), on_android), "{prompt}");
        }
        assert!(!phone_app_request(&words("look up a price for this gpu"), true));
        assert!(!phone_app_request(&words("test chrome on this computer"), false));
        assert!(!phone_app_request(&words("open the file"), true));
        for prompt in ["want you to open and play brotato", "please could you launch and play quartz garden", "i want you to please open unfamiliar app"] {
            assert!(phone_app_request(&words(prompt), true), "{prompt}");
        }
        assert!(phone_game_request(&words("want you to open and play brotato"), true));
        assert!(phone_game_request(&words("play quartz garden"), true));
        assert!(!phone_game_request(&words("please open and play a movie"), true));
        assert!(!phone_app_request(&words("want you to open and play quartz garden on my computer"), true));
        assert!(!phone_app_request(&words("open the calendar on my computer"), true));
        assert!(!phone_app_request(&words("debug the android app build"), false));
        assert!(phone_game_request(&words("play chess on this phone"), true));
        assert!(phone_game_request(&words("finish the settlers game on my flip7"), false));
        assert!(!phone_game_request(&words("how do you play polytopia on this phone"), true));
        let economy = words("in my saved polytopia match train one useful unit and build one improvement");
        assert!(phone_game_request(&economy, true));
        assert!(phone_app_request(&economy, true));
        assert!(!phone_app_request(&economy, false));
        assert!(!phone_game_request(&words("build a new game on my phone"), true));
        assert!(!phone_game_request(&words("how do i train soldiers in polytopia"), true));
        assert!(!phone_game_request(&words("play a jazz playlist on this phone"), true));

        let mut state = obj(vec![
            ("active", Num("0".into())),
            ("harness_native_source", obj(vec![("id", s("user-turn")), ("chat", Num("0".into()))])),
        ]);
        capture(&mut state, "Quickly look up this price in Chrome on my Flip7", &Null, false);
        assert!(uses_phone_app(&state));
        assert!(permits(&state, "device_phone", &Null));
        assert!(take_phone_reply_recovery(&mut state));
        assert!(!take_phone_reply_recovery(&mut state));
        put(&mut state, "steps", Num("1".into()));
        assert!(take_phone_reply_recovery(&mut state));
        put(&mut state, "steps", Num("0".into()));
        capture(&mut state, "Play Polytopia on this phone and finish the match", &Null, false);
        assert!(plays_polytopia(&state));
        assert!(permits(&state, "device_phone", &Null));
        assert!(permits(&state, "web_read", &Null));
        assert!(!permits(&state, "device_shell_command", &Null));
        assert!(take_phone_reply_recovery(&mut state));
        assert!(!take_phone_reply_recovery(&mut state));
        put(&mut state, "steps", Num("1".into()));
        assert!(take_phone_reply_recovery(&mut state));
        capture(&mut state, "Play chess on this phone", &Null, false);
        assert!(plays_phone_game(&state));
        assert!(!plays_polytopia(&state));
        assert!(permits(&state, "hypotheses", &Null));
        capture(&mut state, "Quick lookup of the current price", &Null, false);
        assert!(!uses_phone_app(&state));
        assert!(!permits(&state, "device_phone", &Null));
    }
}

#[cfg(test)]
mod exploration_route_tests {
    use super::*;

    fn turn(st:&Json)->(String,bool){
        let t=get(st,"answer_turn");
        (text(t,"mode"),boolean(t,"rea"))
    }
    fn state(mode:Option<&str>)->Json{
        let mut c=obj(vec![("id",s("route-test"))]);
        if let Some(m)=mode{put(&mut c,"answer_mode",s(m));}
        obj(vec![("active",s("route-test")),("chats",Arr(vec![c]))])
    }

    #[test]
    fn an_open_exploration_goal_keeps_the_rea_route_until_verified() {
        let _lock=ROUTE_TEST_LOCK.lock().unwrap();
        let prior=std::env::var_os("RLLM_DATA_DIR");
        let dir=std::env::current_dir().unwrap_or_else(|_|std::path::PathBuf::from("."))
            .join("output").join("checks")
            .join(format!("rllm_route_test_{}",std::process::id()));
        let graph_dir=dir.join("exploration");
        let _=std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&graph_dir).unwrap();
        std::env::set_var("RLLM_DATA_DIR",&dir);
        let write=|goal:&str,verified:bool|{
            crate::data_root::write_atomic(&graph_dir.join("graph.json"),
                obj(vec![("goal",s(goal)),("verified",Bool(verified)),("nodes",Arr(vec![])),("edges",Arr(vec![])),("frontier",Arr(vec![]))]).string().as_bytes()).unwrap();
        };
        let follow_up="ok, keep going";

        let mut st=state(None);
        capture(&mut st,follow_up,&Null,false);
        let (mode,rea)=turn(&st);
        assert_ne!(mode,"investigate","no goal: a plain follow-up is not routed to investigation");
        assert!(!rea,"no goal: rea is not offered");

        write("Verify the living room TV is powered on",false);
        let mut st=state(None);
        capture(&mut st,follow_up,&Null,false);
        assert_eq!(turn(&st),("investigate".to_string(),true),"open goal keeps Investigate and rea");
        let mut st=state(None);
        capture(&mut st,follow_up,&Null,true);
        assert_eq!(turn(&st),("investigate".to_string(),true),"open goal keeps Investigate with attachments");

        let mut st=state(Some("direct"));
        capture(&mut st,follow_up,&Null,false);
        assert_eq!(turn(&st),("direct".to_string(),false),"explicit Direct mode wins over an open goal");

        write("Verify the living room TV is powered on",true);
        let mut st=state(None);
        capture(&mut st,follow_up,&Null,false);
        let (mode,rea)=turn(&st);
        assert_ne!(mode,"investigate","verified goal closes the route");
        assert!(!rea,"verified goal stops offering rea");

        write("   ",false);
        let mut st=state(None);
        capture(&mut st,follow_up,&Null,false);
        assert!(!turn(&st).1,"blank goal is not open");

        match prior{Some(v)=>std::env::set_var("RLLM_DATA_DIR",v),None=>std::env::remove_var("RLLM_DATA_DIR")}
        let _=std::fs::remove_dir_all(&dir);
    }
}
