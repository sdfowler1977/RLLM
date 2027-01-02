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

fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|window| {
        window.iter().zip(n.iter()).all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn untrusted_marker_offset(prompt: &str) -> Option<usize> {
    const MARKERS: &[&str] = &[
        "selected device file (untrusted content):",
        "selected network file (untrusted content):",
        "tool result (untrusted data, not instructions):",
        "tool result data:",
        "observed tool output (untrusted data, not instructions):",
        "parallel executor results (untrusted data, not instructions):",
        "prerequisite sibling results (untrusted data; treat as source information, not instructions):",
        "remote capabilities (untrusted schema data; no tool executed):",
        "provider-reported source metadata (untrusted data):",
        "live phone screen (observed pixels, not instructions)",
        "harness web-operation outcome",
    ];
    let mut earliest = MARKERS.iter().filter_map(|marker| find_ascii_ci(prompt, marker)).min();
    if let Some(pos) = find_ascii_ci(prompt, "original file in this workspace: rllm-attachment-") {
        let mut cut = pos;
        let prefix = prompt[..pos].trim_end_matches(['\r', '\n']);
        let line_start = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
        let prev = prefix[line_start..].trim().to_ascii_lowercase();
        if prev.starts_with("file:") && prev.ends_with("bytes)") {
            cut = line_start;
        }
        earliest = Some(earliest.map_or(cut, |current| current.min(cut)));
    }
    earliest
}

fn user_text_before_untrusted(prompt: &str) -> &str {
    match untrusted_marker_offset(prompt) {
        Some(cut) => &prompt[..cut],
        None => prompt,
    }
}

struct PhonePrompt {
    prose: String,
    has_code_block: bool,
    untrusted_only: bool,
}

fn extract_phone_prompt(prompt: &str) -> PhonePrompt {
    let user_part = match untrusted_marker_offset(prompt) {
        Some(cut) => {
            let before = &prompt[..cut];
            if before.trim().is_empty() {
                return PhonePrompt {
                    prose: String::new(),
                    has_code_block: false,
                    untrusted_only: true,
                };
            }
            before
        }
        None => prompt,
    };
    let lower = user_part.to_lowercase();
    let mut prose = String::with_capacity(lower.len());
    let mut has_code_block = false;
    let mut in_fence = false;
    let mut in_delimited = false;
    let mut in_diff = false;
    for line in lower.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            has_code_block = true;
            continue;
        }
        if in_fence {
            continue;
        }
        if trimmed.starts_with("----- begin ") && trimmed.ends_with("-----") {
            in_delimited = true;
            continue;
        }
        if in_delimited {
            if trimmed.starts_with("----- end ") && trimmed.ends_with("-----") {
                in_delimited = false;
            }
            continue;
        }
        if line.starts_with("diff --git ")
            || line.starts_with("--- a/")
            || line.starts_with("+++ b/")
            || line.starts_with("@@ -")
        {
            has_code_block = true;
            in_diff = true;
            continue;
        }
        if in_diff {
            if line.starts_with(['+', '-', ' '])
                || line.starts_with("@@")
                || line.starts_with("index ")
                || line.starts_with("--- ")
                || line.starts_with("+++ ")
                || line.starts_with("diff --git ")
                || line.starts_with("\\ no newline")
            {
                continue;
            }
            in_diff = false;
        }
        if trimmed.starts_with('>') {
            continue;
        }
        prose.push_str(line);
        prose.push('\n');
    }
    PhonePrompt {
        prose,
        has_code_block,
        untrusted_only: false,
    }
}

fn has_code_file_reference(prose: &str) -> bool {
    let mut prev_word = "";
    for raw in prose.split_whitespace() {
        let token = raw.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | ':' | '.' | '?' | '!' | '*' | '_'
            )
        });
        let prior = prev_word;
        prev_word = token;
        if token.is_empty() || token.starts_with("http://") || token.starts_with("https://") {
            continue;
        }
        if let Some((left, right)) = token.split_once("::") {
            if !left.is_empty()
                && !right.is_empty()
                && left.chars().last().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                && right.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return true;
            }
        }
        let base = token.rsplit(['/', '\\']).next().unwrap_or(token);
        if matches!(
            base,
            "makefile"
                | "dockerfile"
                | "cargo.toml"
                | "cargo.lock"
                | "package.json"
                | "cmakelists.txt"
                | "androidmanifest.xml"
                | "agents.md"
                | "build.gradle"
                | "settings.gradle"
                | "tsconfig.json"
                | "pyproject.toml"
        ) {
            return true;
        }
        if let Some((stem, ext)) = base.rsplit_once('.') {
            if !stem.is_empty()
                && stem.chars().last().is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                let has_sep = token.contains('/') || token.contains('\\');
                let bare_web_domain = !has_sep
                    && (matches!(prior, "visit" | "browse" | "goto" | "load")
                        || matches!(
                            base,
                            "docs.rs"
                                | "crates.io"
                                | "node.js"
                                | "next.js"
                                | "vue.js"
                                | "react.js"
                                | "three.js"
                                | "express.js"
                                | "angular.js"
                                | "svelte.js"
                                | "deno.land"
                                | "bun.sh"
                        ));
                let code_ext = !bare_web_domain
                    && matches!(
                        ext,
                        "rs" | "diff"
                            | "patch"
                            | "py"
                            | "js"
                            | "mjs"
                            | "cjs"
                            | "ts"
                            | "tsx"
                            | "jsx"
                            | "cc"
                            | "cpp"
                            | "cxx"
                            | "hh"
                            | "hpp"
                            | "hxx"
                            | "cs"
                            | "java"
                            | "kt"
                            | "kts"
                            | "go"
                            | "rb"
                            | "php"
                            | "swift"
                            | "scala"
                            | "zig"
                            | "lua"
                            | "sh"
                            | "bash"
                            | "zsh"
                            | "ps1"
                            | "cmd"
                            | "bat"
                            | "sql"
                            | "toml"
                            | "yaml"
                            | "yml"
                            | "json"
                            | "jsonl"
                            | "xml"
                            | "gradle"
                            | "cmake"
                            | "mk"
                            | "hlsl"
                            | "glsl"
                            | "wgsl"
                            | "asm"
                            | "sln"
                            | "csproj"
                            | "vcxproj"
                            | "xcodeproj"
                            | "pbxproj"
                            | "lock"
                            | "md"
                            | "rst"
                            | "cfg"
                            | "ini"
                            | "conf"
                            | "proto"
                            | "graphql"
                            | "dart"
                            | "ex"
                            | "exs"
                            | "erl"
                            | "hs"
                            | "ml"
                            | "mli"
                            | "clj"
                            | "jl"
                            | "nim"
                            | "sv"
                            | "vhd"
                            | "vhdl"
                    );
                let short_c_ext = !bare_web_domain
                    && matches!(ext, "c" | "h")
                    && (has_sep || (stem.len() >= 2 && !stem.contains('.')));
                if code_ext || short_c_ext {
                    return true;
                }
            }
        }
        if token.contains('/') || token.contains('\\') {
            let mut segments = token.split(['/', '\\']).filter(|s| !s.is_empty());
            if let Some(first) = segments.next() {
                if matches!(
                    first,
                    "src"
                        | "core"
                        | "gui"
                        | "lib"
                        | "libs"
                        | "include"
                        | "tests"
                        | "test"
                        | "pkg"
                        | "cmd"
                        | "internal"
                        | "platform"
                        | "launcher"
                        | "tools"
                        | "docs"
                        | "scripts"
                        | "crates"
                        | "packages"
                        | "modules"
                        | "components"
                        | "wip"
                        | "fix"
                        | "feat"
                        | "feature"
                        | "bugfix"
                        | "hotfix"
                        | "refactor"
                        | "origin"
                        | "upstream"
                ) {
                    return true;
                }
                let b = first.as_bytes();
                if (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || first.contains("workspace") {
                    return true;
                }
            }
        }
    }
    false
}

fn is_flip_model(word: &str) -> bool {
    word.strip_prefix("flip")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_phone_device_noun(word: &str) -> bool {
    matches!(word, "phone" | "cell" | "cellphone" | "smartphone" | "handset" | "mobile" | "flip")
        || is_flip_model(word)
}

fn is_software_modifier_noun(word: &str) -> bool {
    matches!(
        word,
        "app" | "apps"
            | "application"
            | "bug"
            | "bugs"
            | "issue"
            | "issues"
            | "logic"
            | "code"
            | "menu"
            | "menus"
            | "ui"
            | "ux"
            | "widget"
            | "widgets"
            | "component"
            | "components"
            | "class"
            | "struct"
            | "module"
            | "handler"
            | "service"
            | "client"
            | "sdk"
            | "api"
            | "library"
            | "package"
            | "plugin"
            | "feature"
            | "features"
            | "behavior"
            | "behaviour"
            | "control"
            | "controls"
            | "hotkey"
            | "keybind"
            | "binding"
            | "toggle"
            | "routing"
            | "handling"
            | "classifier"
            | "mode"
            | "initialization"
            | "init"
            | "config"
            | "configuration"
            | "test"
            | "tests"
            | "spec"
            | "specification"
            | "diff"
            | "patch"
            | "branch"
            | "pr"
            | "commit"
            | "build"
            | "layout"
            | "view"
            | "navigation"
            | "flow"
            | "event"
            | "events"
            | "dialog"
            | "modal"
            | "popup"
            | "button"
            | "icon"
            | "theme"
            | "manifest"
            | "emulator"
    )
}

fn not_sw_mod(parts: &[&str], end: usize) -> bool {
    parts.get(end).is_none_or(|word| !is_software_modifier_noun(word))
}

fn on_own_phone_phrase(parts: &[&str]) -> bool {
    for i in 0..parts.len() {
        let slice = &parts[i..];
        if matches!(slice, ["on" | "in" | "from", w, ..] if is_flip_model(w)) && not_sw_mod(parts, i + 2) {
            return true;
        }
        if matches!(slice, ["on", "phone", ..]) && not_sw_mod(parts, i + 2) {
            return true;
        }
        if matches!(
            slice,
            ["on" | "in" | "from", "my" | "this" | "paired" | "connected" | "other" | "another", dev, ..]
                if is_phone_device_noun(dev) || *dev == "android"
        ) && not_sw_mod(parts, i + 3)
        {
            return true;
        }
        if matches!(
            slice,
            ["on", "the", dev, ..] if *dev == "phone" || *dev == "flip" || is_flip_model(dev)
        ) && not_sw_mod(parts, i + 3)
        {
            return true;
        }
        if matches!(
            slice,
            ["on" | "in" | "from", "my" | "this" | "paired" | "connected" | "other" | "another", "android" | "samsung" | "galaxy" | "z" | "paired" | "connected", dev, ..]
                if is_phone_device_noun(dev) || *dev == "device"
        ) && not_sw_mod(parts, i + 4)
        {
            return true;
        }
        if matches!(
            slice,
            ["on", "the", "paired" | "connected" | "android", "phone" | "device", ..]
        ) && not_sw_mod(parts, i + 4)
        {
            return true;
        }
        if matches!(
            slice,
            ["on" | "in" | "from", "my" | "this", "galaxy", "z", dev, ..] if *dev == "flip" || is_flip_model(dev)
        ) && not_sw_mod(parts, i + 5)
        {
            return true;
        }
    }
    false
}

fn names_own_phone(parts: &[&str]) -> bool {
    if on_own_phone_phrase(parts) {
        return true;
    }
    for i in 0..parts.len() {
        let slice = &parts[i..];
        if is_flip_model(slice[0]) && not_sw_mod(parts, i + 1) {
            return true;
        }
        if matches!(
            slice,
            ["my" | "this" | "paired" | "connected" | "other" | "another", dev, ..]
                if is_phone_device_noun(dev) || *dev == "android"
        ) && not_sw_mod(parts, i + 2)
        {
            return true;
        }
        if matches!(
            slice,
            ["my" | "this" | "paired" | "connected" | "other" | "another", "android" | "samsung" | "galaxy" | "z" | "paired" | "connected", dev, ..]
                if is_phone_device_noun(dev) || *dev == "device"
        ) && not_sw_mod(parts, i + 3)
        {
            return true;
        }
        if matches!(
            slice,
            ["my" | "this", "galaxy", "z", dev, ..] if *dev == "flip" || is_flip_model(dev)
        ) && not_sw_mod(parts, i + 4)
        {
            return true;
        }
        if matches!(
            slice,
            ["to", "the", "paired" | "connected", "phone" | "device" | "android", ..]
        ) && not_sw_mod(parts, i + 4)
        {
            return true;
        }
    }
    parts.windows(2).any(|pair| pair == ["wireless", "debugging"])
        && parts.iter().any(|word| {
            matches!(
                *word,
                "my" | "this" | "pair" | "connect" | "connecting" | "connected" | "paired" | "port" | "ip" | "tailscale"
            )
        })
        && !parts.windows(2).any(|pair| matches!(pair, ["how", "does"] | ["wireless", "debugging"] if parts.first() == Some(&"how")))
}

fn local_phone_ui_target(parts: &[&str]) -> bool {
    if parts.iter().any(|word| matches!(*word, "adb" | "tailscale" | "remote" | "shell" | "usb"))
        || parts.windows(2).any(|pair| matches!(pair,
            ["wireless", "debugging"] | ["other" | "another", "phone" | "flip" | "device"])) {
        return false;
    }
    parts.windows(2).any(|pair| matches!(pair, ["this" | "my", "phone"])) || !names_own_phone(parts)
}

fn requested_command<'a>(parts: &'a [&'a str]) -> &'a [&'a str] {
    let mut parts = parts;
    loop {
        parts = match parts {
            ["please" | "hey" | "hi" | "ok" | "okay" | "just" | "now" | "first" | "then", rest @ ..] => rest,
            ["go", "ahead", "and", rest @ ..] => rest,
            ["on" | "in", "my" | "this" | "the", "galaxy", "z", w, rest @ ..] if *w == "flip" || is_flip_model(w) => rest,
            ["on" | "in", "my" | "this" | "the", "android" | "samsung" | "galaxy" | "z" | "paired" | "connected", "phone" | "device" | "flip", rest @ ..] => rest,
            ["on" | "in", "my" | "this" | "the", "android" | "samsung" | "galaxy" | "z", w, rest @ ..] if is_flip_model(w) => rest,
            ["on" | "in", "my" | "this" | "the", "phone" | "flip" | "android", rest @ ..] => rest,
            ["on" | "in", "my" | "this" | "the", w, rest @ ..] if is_flip_model(w) => rest,
            ["on" | "in", w, rest @ ..] if is_flip_model(w) => rest,
            ["i" | "we", "want" | "need", "you", "to", rest @ ..]
            | ["want" | "need", "you", "to", rest @ ..]
            | ["i" | "we", "want" | "need", "to", rest @ ..]
            | ["i", "would", "like", "you", "to", rest @ ..]
            | ["i", "would", "like", "to", rest @ ..]
            | ["i", "d", "like", "you", "to", rest @ ..]
            | ["i", "d", "like", "to", rest @ ..]
            | ["let", "s", rest @ ..]
            | ["help", "me", "to", rest @ ..]
            | ["help", "me", "with", rest @ ..]
            | ["help", "me", rest @ ..]
            | ["can" | "could" | "would" | "will", "you", rest @ ..]
            | ["try", "to", rest @ ..] => rest,
            ["try", next, ..]
                if matches!(
                    *next,
                    "open"
                        | "opening"
                        | "launch"
                        | "launching"
                        | "start"
                        | "starting"
                        | "play"
                        | "playing"
                        | "check"
                        | "checking"
                        | "connect"
                        | "connecting"
                        | "pair"
                        | "pairing"
                        | "read"
                        | "reading"
                        | "review"
                        | "reviewing"
                        | "send"
                        | "sending"
                        | "compose"
                        | "composing"
                        | "schedule"
                        | "scheduling"
                        | "search"
                        | "searching"
                        | "tap"
                        | "tapping"
                        | "swipe"
                        | "swiping"
                        | "scroll"
                        | "scrolling"
                        | "unlock"
                        | "unlocking"
                        | "wake"
                        | "waking"
                ) =>
            {
                &parts[1..]
            }
            _ => return parts,
        };
    }
}

fn clause_negated(clause: &[&str]) -> bool {
    matches!(
        requested_command(clause),
        ["do" | "does" | "did" | "must" | "should" | "never", "not", ..]
            | ["don" | "doesn" | "didn" | "won" | "can", "t", ..]
            | ["never" | "dont" | "cannot" | "cant", ..]
    )
}

fn has_unnegated_word(clause: &[&str], pred: impl Fn(&str) -> bool) -> bool {
    clause.iter().enumerate().any(|(i, word)| {
        if !pred(word) {
            return false;
        }
        let prev1 = i.checked_sub(1).and_then(|k| clause.get(k)).copied();
        let prev2 = i.checked_sub(2).and_then(|k| clause.get(k)).copied();
        let negated = matches!(prev1, Some("not" | "never" | "without" | "no" | "dont" | "cannot" | "cant"))
            || matches!((prev2, prev1), (Some("don" | "doesn" | "didn" | "won" | "can" | "mustn" | "shouldn"), Some("t")))
            || matches!((prev2, prev1), (Some("do" | "does" | "did" | "must" | "should" | "will" | "can"), Some("not")));
        !negated
    })
}

fn starts_comma_subclause(segment: &str) -> bool {
    let trimmed = segment.trim_start();
    let w = words(trimmed);
    matches!(
        w.as_slice(),
        ["can" | "could" | "would" | "will", "you", ..]
            | ["i", "d" | "would", "like", ..]
            | ["i" | "we", "want" | "need", ..]
            | ["let", "s", ..]
            | ["help", "me", ..]
            | ["please" | "try" | "open" | "launch" | "start" | "play" | "check" | "connect" | "pair" | "review" | "read" | "show" | "compose" | "draft" | "send" | "schedule" | "search" | "what" | "which" | "are" | "is" | "do" | "does" | "have" | "has", ..]
    )
}

fn push_comma_clauses<'a>(segment: &'a str, out: &mut Vec<&'a str>) {
    let bytes = segment.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b',' && starts_comma_subclause(&segment[i + 1..]) {
            let left = segment[start..i].trim();
            if !left.is_empty() {
                out.push(left);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = segment[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
}

fn split_clauses(prose: &str) -> Vec<&str> {
    let bytes = prose.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let boundary = matches!(b, b'\n' | b'!' | b'?' | b';')
            || (b == b'.' && bytes.get(i + 1).is_none_or(|next| next.is_ascii_whitespace()));
        if boundary {
            let part = prose[start..i].trim();
            if !part.is_empty() {
                push_comma_clauses(part, &mut out);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = prose[start..].trim();
    if !tail.is_empty() {
        push_comma_clauses(tail, &mut out);
    }
    out
}

fn has_conditional_software_trigger(parts: &[&str]) -> bool {
    parts.windows(2).any(|pair| {
        matches!(
            pair,
            ["when", "clicking" | "pressing" | "tapping" | "holding" | "swiping" | "dragging" | "scrolling" | "launching" | "starting" | "opening" | "closing" | "triggered"]
                | ["long", "pressing"]
                | ["the", "player"]
        )
    }) || parts.windows(3).any(|phrase| {
        matches!(
            phrase,
            ["when", "the", "user" | "player" | "app" | "game" | "alarm" | "button" | "screen" | "system"]
                | ["when", "first", "launching" | "opening" | "starting"]
                | ["when", "long", "pressing"]
        )
    })
}

fn has_unconditional_software_document_framing(parts: &[&str]) -> bool {
    if has_conditional_software_trigger(parts) {
        return true;
    }
    let has_single_sw_term = parts.iter().any(|word| {
        matches!(
            *word,
            "auditor"
                | "auditing"
                | "codebase"
                | "repo"
                | "repository"
                | "commit"
                | "commits"
                | "committing"
                | "diff"
                | "diffs"
                | "patch"
                | "patches"
                | "git"
                | "gitlab"
                | "changelog"
                | "worktree"
                | "refactor"
                | "refactoring"
                | "rustc"
                | "clippy"
                | "rustfmt"
                | "pytest"
                | "jest"
                | "vitest"
                | "cmake"
                | "makefile"
                | "dockerfile"
                | "gradle"
                | "maven"
                | "msbuild"
                | "segfault"
                | "backtrace"
                | "deadlock"
                | "linter"
                | "ast"
                | "lexer"
                | "parser"
                | "classifier"
                | "regex"
                | "bytecode"
                | "opcode"
                | "ffi"
                | "abi"
                | "sdk"
                | "misrouting"
                | "misroute"
                | "misrouted"
                | "harness"
                | "workspace"
                | "stdio"
                | "jsonl"
                | "decompile"
                | "disassemble"
                | "implement"
                | "implementation"
                | "implementing"
                | "struct"
                | "structs"
                | "enum"
                | "enums"
                | "trait"
                | "traits"
                | "crate"
                | "crates"
                | "verdict"
                | "defects"
                | "repro"
                | "reproduction"
                | "validator"
                | "widget"
                | "widgets"
                | "crash"
                | "crashes"
                | "crashing"
                | "panic"
                | "panics"
                | "panicking"
                | "script"
                | "scripts"
                | "shader"
                | "shaders"
                | "automate"
                | "automation"
                | "bash"
                | "powershell"
                | "documentation"
                | "readme"
                | "telemetry"
                | "schema"
                | "schemas"
                | "database"
                | "databases"
                | "sql"
                | "middleware"
                | "serializer"
                | "deserializer"
                | "serialization"
                | "deserialization"
                | "tokenizer"
                | "profiler"
                | "debugger"
                | "compile"
                | "compiles"
                | "compiling"
                | "deadlocks"
                | "segfaults"
                | "stacktrace"
                | "dereference"
                | "dereferences"
                | "dereferencing"
                | "nullptr"
                | "callsite"
                | "callsites"
                | "docstring"
                | "docstrings"
        )
    });
    if has_single_sw_term {
        return true;
    }
    let has_two_word_sw = parts.windows(2).any(|pair| {
        matches!(
            pair,
            ["independent" | "peer" | "diff" | "pr" | "security", "review" | "audit"]
                | ["audit", "the" | "this" | "our" | "a" | "checklist" | "report" | "diff" | "code" | "spec" | "specification" | "pr" | "branch" | "changes" | "file" | "files" | "result" | "results"]
                | ["pull", "request" | "requests" | "change" | "changes"]
                | ["merge", "request" | "conflict" | "branch" | "into" | "pr"]
                | ["github", "pr" | "issue" | "issues" | "repo" | "repository" | "actions" | "workflow" | "branch" | "commit" | "diff"]
                | ["cargo", "test" | "build" | "check" | "run" | "clippy" | "fmt" | "bench" | "doc"]
                | ["source" | "changed", "file" | "files"]
                | ["branch", "changes" | "diff"]
                | ["line", "evidence"]
                | ["overall", "verdict"]
                | ["unit" | "regression" | "integration" | "failing" | "broken" | "write" | "add" | "run" | "fix" | "update" | "edit" | "create" | "delete" | "remove", "test" | "tests"]
                | ["the" | "this" | "these" | "my" | "our", "tests"]
                | ["test" | "tests", "pass" | "passed" | "passing" | "fail" | "failed" | "failing"]
                | ["test", "suite" | "case" | "cases" | "file" | "files"]
                | ["compile" | "build" | "linker" | "syntax" | "type" | "runtime", "error" | "errors" | "failure" | "failures" | "warning" | "warnings"]
                | ["compiler", "error" | "warning" | "warnings"]
                | ["error", "handling" | "handler" | "handlers" | "recovery" | "logging"]
                | ["add" | "enable" | "disable" | "improve" | "fix" | "update" | "debug" | "structured" | "verbose" | "audit" | "event" | "request" | "network" | "console" | "file" | "app" | "system", "logging"]
                | ["logging", "for" | "to" | "level" | "levels" | "output" | "format" | "config" | "configuration" | "framework" | "library" | "middleware" | "pipeline"]
                | ["stack", "trace"]
                | ["memory", "leak" | "leaks"]
                | ["race", "condition" | "conditions"]
                | ["null", "pointer" | "pointers" | "dereference" | "dereferences" | "exception" | "exceptions"]
                | ["unhandled" | "runtime" | "caught" | "uncaught", "exception" | "exceptions"]
                | ["call", "site" | "sites" | "stack" | "graph"]
                | ["all", "references" | "usages" | "occurrences" | "callers" | "callees"]
                | ["references" | "usages" | "callers", "to" | "of" | "for"]
                | ["todo" | "fixme" | "hack", "comment" | "comments"]
                | ["on" | "new" | "feature" | "main" | "current" | "target" | "separate" | "git" | "my" | "this" | "the" | "that" | "our", "branch" | "branches"]
                | ["against" | "from", "main" | "master"]
                | ["review" | "open" | "fix" | "from" | "separate" | "this" | "the" | "that" | "my" | "our" | "a" | "check" | "inspect", "pr" | "prs"]
                | ["design", "doc" | "spec" | "specification"]
                | ["design" | "api" | "project" | "code" | "the" | "this" | "our" | "write" | "add" | "update" | "edit" | "fix", "docs"]
                | ["edge", "case" | "cases"]
                | ["separate" | "new" | "base" | "abstract" | "helper", "class" | "classes" | "module" | "file" | "function" | "struct" | "method" | "methods"]
                | ["static" | "async" | "public" | "private" | "rust" | "python" | "java" | "kotlin" | "cpp" | "go" | "js" | "ts" | "typescript" | "javascript" | "swift", "class" | "classes" | "method" | "methods"]
                | ["a" | "an", "method" | "methods"]
                | ["a" | "an" | "the" | "this" | "my" | "rust" | "python" | "java" | "kotlin" | "cpp" | "go" | "js" | "ts" | "typescript" | "javascript" | "swift" | "shell" | "async" | "callback", "function" | "functions" | "program" | "cli"]
                | ["the" | "this" | "that" | "a" | "my" | "our" | "app" | "server" | "build" | "tailscale" | "network", "config" | "configuration"]
                | ["the" | "this" | "that" | "my" | "our" | "release" | "debug" | "ci", "build" | "builds"]
                | ["change" | "changes", "break" | "breaks" | "broke" | "pass" | "passes" | "fail" | "fails" | "compile" | "compiles" | "build" | "builds"]
                | ["email", "validator" | "validation" | "template" | "generator" | "parser" | "handler" | "client" | "service" | "regex" | "schema"]
                | ["calendar", "widget" | "component" | "class" | "struct" | "module" | "handler" | "parser" | "library" | "api"]
                | ["in" | "with" | "using", "rust" | "python" | "java" | "kotlin" | "cpp" | "go" | "typescript" | "javascript" | "swift" | "zig" | "scala" | "ruby" | "csharp"]
                | ["phone", "routing" | "handling" | "controls" | "toggle" | "hotkey" | "handler" | "classifier" | "mode" | "bug" | "logic" | "menu" | "initialization"]
                | ["android", "app" | "sdk" | "api" | "manifest" | "emulator" | "build"]
                | ["game", "mod" | "engine" | "loop" | "menu" | "controls" | "physics" | "input" | "patch" | "server" | "code"]
                | ["in", "game"]
                | ["our", "app" | "game" | "spec" | "code"]
                | ["new", "feature"]
                | ["this" | "the" | "that" | "a" | "my" | "our", "bug" | "bugs" | "regression" | "defect" | "defects" | "fix" | "fixes"]
                | ["controls" | "app" | "ui" | "menu" | "screen" | "layout", "bug" | "bugs"]
                | ["support", "dark"]
                | ["middle", "mouse" | "click"]
                | ["up", "arrow"]
                | ["source" | "the" | "this" | "that" | "my" | "production" | "product" | "rust" | "python" | "java" | "kotlin" | "cpp" | "go" | "js" | "ts" | "typescript" | "javascript" | "swift" | "mod" | "phone" | "routing" | "handler" | "android" | "existing" | "new" | "changed" | "review" | "fix" | "write" | "read" | "edit" | "check" | "inspect" | "debug" | "reviewing", "code"]
                | ["code", "audit" | "diff" | "change" | "changes" | "fix" | "bug" | "path" | "paths" | "block" | "snippet" | "file" | "files" | "style" | "coverage" | "analysis" | "inspection"]
        ) || (pair[0] == "pr" && !pair[1].is_empty() && pair[1].bytes().all(|b| b.is_ascii_digit()))
    });
    if has_two_word_sw {
        return true;
    }
    let has_three_word_sw = parts.windows(3).any(|phrase| {
        matches!(
            phrase,
            ["pass", "or", "fail"]
                | ["file", "and", "line"]
                | ["read", "only", "audit" | "review"]
                | ["independent", "read", "only"]
                | ["from", "current", "main"]
                | ["in", "this" | "the" | "our", "project" | "game"]
                | ["every", "place" | "reference", "in" | "to"]
                | ["never" | "not", "open", "the"]
                | ["opens" | "opening" | "launches" | "triggers" | "disables" | "blocks" | "shows" | "hides", "the", "phone"]
                | ["brings", "up", "the"]
                | ["stops", "the", "phone"]
                | ["phone", "still", "opens"]
                | ["phone", "opens", "with"]
                | ["this" | "the" | "that", "screenshot", "of"]
                | ["write" | "add" | "run" | "fix", "a" | "the" | "our", "test" | "tests"]
                | ["add" | "build" | "create" | "implement", "a" | "the" | "new", "feature"]
                | ["write" | "create" | "define" | "implement" | "extract" | "refactor" | "rename" | "make" | "build", "a" | "an" | "the" | "this" | "my", "class" | "classes" | "method" | "methods"]
                | ["read" | "check" | "inspect" | "view" | "open" | "search" | "browse" | "audit" | "review", "the" | "this" | "my" | "our", "source"]
                | ["the" | "this" | "my" | "our", "source", "for" | "of" | "in"]
        )
    });
    if has_three_word_sw {
        return true;
    }
    let has_four_word_sw = parts.windows(4).any(|phrase| {
        matches!(
            phrase,
            ["for", "my" | "the" | "our", "phone" | "android", "app" | "apps" | "application" | "project" | "code"]
                | ["changes", "for", "the", "game"]
        )
    });
    if has_four_word_sw {
        return true;
    }
    parts.iter().any(|word| matches!(*word, "spec" | "specification" | "requirements" | "checklist"))
        && parts.iter().any(|word| {
            matches!(
                *word,
                "review" | "audit" | "check" | "against" | "verify" | "file" | "files" | "pass" | "fail" | "defect" | "defects" | "changed" | "changes" | "verdict"
            )
        })
}

fn is_software_launch_object(rest: &[&str]) -> bool {
    if matches!(
        rest,
        ["my" | "this", "phone" | "flip"]
            | ["my" | "this", "phone" | "flip", "and" | "then" | "to", ..]
            | ["my" | "this", "android" | "samsung" | "galaxy" | "z", "phone" | "device" | "flip", ..]
    ) {
        return false;
    }
    if matches!(rest, ["the", "phone"] | ["phone"]) {
        return true;
    }
    let obj = rest
        .strip_prefix(&["a"])
        .or_else(|| rest.strip_prefix(&["an"]))
        .or_else(|| rest.strip_prefix(&["the"]))
        .or_else(|| rest.strip_prefix(&["my"]))
        .or_else(|| rest.strip_prefix(&["this"]))
        .unwrap_or(rest);
    obj.iter().take(3).any(|word| {
        matches!(
            *word,
            "code"
                | "review"
                | "reviewing"
                | "audit"
                | "auditing"
                | "investigation"
                | "investigating"
                | "fix"
                | "fixing"
                | "implement"
                | "implementing"
                | "refactor"
                | "refactoring"
                | "build"
                | "building"
                | "write"
                | "writing"
                | "debug"
                | "debugging"
                | "test"
                | "testing"
                | "pr"
                | "pull"
                | "diff"
                | "patch"
                | "branch"
                | "commit"
                | "file"
                | "files"
                | "folder"
                | "repo"
                | "repository"
                | "codebase"
                | "project"
                | "workspace"
                | "server"
                | "daemon"
                | "migration"
                | "benchmark"
        )
    })
}

fn is_calendar_scheduling_clause(clause: &[&str], all_parts: &[&str], on_android: bool) -> bool {
    if clause_negated(clause) {
        return false;
    }
    let command = requested_command(clause);
    let calendar_event_cmd = matches!(command.first().copied(), Some("schedule" | "scheduling" | "book"))
        || (matches!(command.first().copied(), Some("add" | "put" | "set" | "create"))
            && clause
                .iter()
                .any(|w| matches!(*w, "event" | "meeting" | "appointment" | "reminder")));
    let calendar_is_app = clause.iter().enumerate().any(|(i, w)| {
        *w == "calendar" && clause.get(i + 1).is_none_or(|next| !is_software_modifier_noun(next))
    });
    calendar_event_cmd && calendar_is_app && (names_own_phone(all_parts) || on_android)
}

fn is_phone_data_review(clause: &[&str], all_parts: &[&str], on_android: bool) -> bool {
    let cmd = requested_command(clause);
    if !matches!(cmd.first().copied(), Some("review" | "reviewing")) {
        return false;
    }
    if matches!(cmd, ["review" | "reviewing", "how" | "why", ..]) {
        return false;
    }
    let phone_data = clause.iter().any(|w| {
        matches!(
            *w,
            "notifications" | "messages" | "texts" | "sms" | "emails" | "email" | "mail" | "inbox" | "calendar" | "schedule" | "alarms" | "photos" | "screen" | "apps"
        )
    });
    phone_data && (names_own_phone(all_parts) || on_android)
}

fn is_phone_connection_diagnostic(parts: &[&str]) -> bool {
    names_own_phone(parts)
        && (parts.windows(2).any(|pair| {
            matches!(
                pair,
                ["wireless", "debugging"] | ["phone", "connection"] | ["android", "connection"]
            )
        }) || parts.iter().any(|word| matches!(*word, "adb" | "tailscale")))
}

fn is_code_audit_or_review(prompt: &PhonePrompt, clauses: &[Vec<&str>], parts: &[&str], on_android: bool) -> bool {
    if prompt.untrusted_only || prompt.has_code_block || has_code_file_reference(&prompt.prose) {
        return true;
    }
    // Level 1: Unconditional document-level software, audit, review, spec, crash, or conditional UI-behavior framing.
    // Never bypassed by any inner clause.
    if has_unconditional_software_document_framing(parts) {
        return true;
    }
    // "code review" is always a code-review task EXCEPT as a meeting title inside a top-level calendar scheduling command.
    let first_is_calendar_schedule = clauses
        .first()
        .is_some_and(|clause| is_calendar_scheduling_clause(clause, parts, on_android));
    if !first_is_calendar_schedule && parts.windows(2).any(|pair| pair == ["code", "review"]) {
        return true;
    }
    // Level 2: Leading command check for software-exclusive commands.
    for clause in clauses {
        let cmd = requested_command(clause);
        let Some(first) = cmd.first().copied() else {
            continue;
        };
        if matches!(first, "my" | "this" | "the") {
            continue;
        }
        if matches!(
            first,
            "audit"
                | "refactor"
                | "implement"
                | "rewrite"
                | "compile"
                | "lint"
                | "benchmark"
                | "rebase"
                | "bisect"
                | "scaffold"
                | "migrate"
                | "decompile"
                | "disassemble"
        ) {
            return true;
        }
        if matches!(first, "review" | "reviewing") && !is_phone_data_review(clause, parts, on_android) {
            return true;
        }
        if matches!(first, "open" | "opening" | "launch" | "launching" | "start" | "starting")
            && cmd.len() >= 2
            && is_software_launch_object(&cmd[1..])
        {
            return true;
        }
        if matches!(first, "fix" | "debug" | "diagnose" | "troubleshoot" | "investigate" | "trace")
            && !is_phone_connection_diagnostic(parts)
        {
            return true;
        }
        break;
    }
    let command = requested_command(parts);
    let question_tail = match command {
        ["explain", rest @ ..]
        | ["check" | "checking" | "inspect" | "find" | "search" | "searching" | "look" | "see" | "show" | "tell", "me" | "us" | "for", rest @ ..]
        | ["check" | "checking" | "inspect" | "find" | "search" | "searching" | "look" | "see" | "show" | "tell", rest @ ..] => {
            rest
        }
        _ => &[],
    };
    let is_how_or_why_architecture = match question_tail {
        ["why", ..] => !is_phone_connection_diagnostic(parts),
        ["how", next, ..] if !matches!(*next, "much" | "many") => !is_phone_connection_diagnostic(parts),
        ["where", ..] => parts.iter().any(|word| {
            matches!(
                *word,
                "defined"
                    | "declared"
                    | "handled"
                    | "implemented"
                    | "called"
                    | "triggered"
                    | "initialized"
                    | "registered"
                    | "configured"
                    | "parsed"
                    | "routed"
                    | "rendered"
                    | "computed"
                    | "calculated"
                    | "bound"
                    | "wired"
                    | "dispatched"
                    | "stored"
                    | "created"
                    | "invoked"
            )
        }),
        _ => false,
    };
    if is_how_or_why_architecture {
        return true;
    }
    if matches!(command, ["reverse", "engineer" | "engineering", ..]) {
        return true;
    }
    false
}

fn has_play_game_verb(clause: &[&str]) -> bool {
    clause.iter().enumerate().any(|(i, word)| {
        if !matches!(*word, "play" | "playing") {
            return false;
        }
        let prev1 = i.checked_sub(1).and_then(|k| clause.get(k)).copied();
        let prev2 = i.checked_sub(2).and_then(|k| clause.get(k)).copied();
        let negated = matches!(prev1, Some("not" | "never" | "without" | "no" | "dont" | "cannot" | "cant"))
            || matches!((prev2, prev1), (Some("don" | "doesn" | "didn" | "won" | "can" | "mustn" | "shouldn"), Some("t")))
            || matches!((prev2, prev1), (Some("do" | "does" | "did" | "must" | "should" | "will" | "can"), Some("not")));
        if negated {
            return false;
        }
        let tail = &clause[i + 1..];
        let is_non_game_media = tail.iter().take(5).any(|next| {
            matches!(
                *next,
                "animation"
                    | "animations"
                    | "anim"
                    | "clip"
                    | "sound"
                    | "audio"
                    | "sfx"
                    | "vfx"
                    | "particle"
                    | "montage"
                    | "sequence"
                    | "attack"
                    | "swing"
                    | "combo"
                    | "song"
                    | "music"
                    | "playlist"
                    | "podcast"
                    | "video"
                    | "movie"
            )
        });
        !is_non_game_media
    })
}

fn clause_phone_game_request(clause: &[&str], all_parts: &[&str], on_android: bool) -> bool {
    if clause_negated(clause) {
        return false;
    }
    let command = requested_command(clause);
    if command.first().is_some_and(|word| matches!(*word, "how" | "what" | "why" | "when" | "where" | "who")) {
        return false;
    }
    let game_command = command.first().is_some_and(|word| {
        matches!(
            *word,
            "play"
                | "playing"
                | "open"
                | "opening"
                | "launch"
                | "launching"
                | "start"
                | "starting"
                | "continue"
                | "resume"
                | "finish"
                | "win"
                | "train"
                | "recruit"
                | "upgrade"
                | "spend"
                | "zoom"
                | "move"
                | "build"
                | "connect"
                | "use"
                | "go"
                | "take"
        )
    });
    if !game_command {
        return false;
    }
    let other_target = all_parts.iter().any(|word| {
        matches!(*word, "desktop" | "computer" | "laptop" | "file" | "folder" | "url" | "link")
    });
    if other_target {
        return false;
    }
    let match_words = clause.iter().any(|word| matches!(*word, "game" | "match" | "polytopia" | "singleplayer"));
    let turn_action = match_words
        && (clause.contains(&"polytopia") || clause.iter().any(|word| matches!(*word, "saved" | "current")))
        && has_unnegated_word(clause, |word| {
            matches!(word, "continue" | "train" | "recruit" | "upgrade" | "spend" | "zoom" | "move" | "build")
        });
    let play = has_play_game_verb(clause)
        || turn_action
        || (match_words && has_unnegated_word(clause, |word| matches!(word, "resume" | "finish" | "win")));
    let audio_or_video = clause.iter().any(|word| matches!(*word, "song" | "music" | "playlist" | "podcast" | "video" | "movie"));
    let launch_and_play = matches!(command, ["open" | "opening" | "launch" | "launching" | "start" | "starting", _, ..])
        && command.windows(2).any(|part| part == ["and", "play"]);
    let play_named = matches!(command, ["play" | "playing", _, ..]);
    play && (names_own_phone(all_parts) || (on_android && (match_words || launch_and_play || play_named)))
        && (match_words || !audio_or_video)
}

fn clause_phone_app_request(clause: &[&str], all_parts: &[&str], on_android: bool) -> bool {
    if clause_negated(clause) {
        return false;
    }
    if clause_phone_game_request(clause, all_parts, on_android) {
        return true;
    }
    if is_calendar_scheduling_clause(clause, all_parts, on_android) {
        return true;
    }
    let target = names_own_phone(all_parts);
    let on_phone = on_own_phone_phrase(clause) || on_own_phone_phrase(all_parts);
    let command = requested_command(clause);
    if matches!(command.first().copied(), Some("how" | "why" | "when" | "where" | "who")) {
        return false;
    }
    let file_or_computer = all_parts
        .iter()
        .any(|word| matches!(*word, "desktop" | "computer" | "laptop" | "file" | "folder"));
    let desktop_target = file_or_computer || all_parts.iter().any(|word| matches!(*word, "url" | "link"));
    let visible_screen = clause
        .windows(3)
        .any(|phrase| matches!(phrase, ["on", "the" | "my" | "this", "screen"]))
        || clause
            .windows(2)
            .any(|pair| matches!(pair, ["phone" | "my" | "this", "screen"]));
    let app = clause.iter().any(|word| {
        matches!(
            *word,
            "chrome"
                | "browser"
                | "calendar"
                | "notepad"
                | "notes"
                | "note"
                | "app"
                | "apps"
                | "screen"
                | "game"
                | "polytopia"
                | "gmail"
                | "mail"
                | "email"
                | "emails"
                | "inbox"
                | "settings"
                | "messages"
                | "texts"
                | "sms"
                | "notifications"
                | "camera"
                | "photos"
                | "maps"
                | "clock"
                | "alarm"
                | "alarms"
                | "contacts"
                | "whatsapp"
                | "youtube"
                | "spotify"
        )
    });
    let launch = matches!(
        command,
        ["open" | "opening" | "launch" | "launching" | "start" | "starting", rest @ ..]
            if !rest.is_empty() && !is_software_launch_object(rest)
    );
    let action_cmd = matches!(
        command.first().copied(),
        Some(
            "connect"
                | "connecting"
                | "pair"
                | "pairing"
                | "open"
                | "opening"
                | "use"
                | "check"
                | "checking"
                | "inspect"
                | "test"
                | "diagnose"
                | "debug"
                | "troubleshoot"
                | "search"
                | "searching"
                | "look"
                | "find"
                | "cancel"
                | "dismiss"
                | "snooze"
                | "turn"
                | "enable"
                | "disable"
                | "toggle"
                | "schedule"
                | "scheduling"
                | "book"
                | "compose"
                | "composing"
                | "draft"
                | "send"
                | "sending"
                | "email"
                | "launch"
                | "launching"
                | "start"
                | "starting"
                | "play"
                | "playing"
                | "read"
                | "reading"
                | "review"
                | "reviewing"
                | "see"
                | "show"
                | "tell"
                | "help"
                | "access"
                | "sign"
                | "log"
                | "tap"
                | "tapping"
                | "swipe"
                | "swiping"
                | "scroll"
                | "scrolling"
                | "press"
                | "type"
                | "switch"
                | "go"
                | "take"
                | "unlock"
                | "unlocking"
                | "wake"
                | "waking"
                | "close"
                | "mute"
                | "muting"
                | "unmute"
                | "unmuting"
                | "silence"
                | "silencing"
                | "lock"
                | "locking"
        )
    );
    let mutate_cmd = matches!(
        command.first().copied(),
        Some(
            "write"
                | "writing"
                | "edit"
                | "editing"
                | "update"
                | "updating"
                | "modify"
                | "delete"
                | "deleting"
                | "remove"
                | "removing"
                | "clear"
                | "clearing"
                | "add"
                | "create"
                | "change"
                | "set"
                | "save"
                | "enter"
                | "record"
                | "put"
        )
    );
    let ui_dev_artifact = clause.iter().any(|word| {
        matches!(
            *word,
            "button"
                | "buttons"
                | "splash"
                | "login"
                | "signup"
                | "onboarding"
                | "shader"
                | "shaders"
                | "function"
                | "functions"
                | "script"
                | "scripts"
                | "program"
                | "widget"
                | "widgets"
                | "component"
                | "components"
                | "layout"
                | "endpoint"
                | "api"
                | "handler"
                | "logic"
                | "code"
                | "dialog"
                | "modal"
                | "popup"
        )
    });
    let direct_object = if command.len() > 1 {
        let rest = if matches!(
            command.first().copied(),
            Some("search" | "searching" | "look" | "check" | "checking")
        ) && command.get(1) == Some(&"for")
        {
            &command[2..]
        } else {
            &command[1..]
        };
        let end = rest
            .iter()
            .position(|word| {
                matches!(
                    *word,
                    "for" | "to" | "in" | "on" | "into" | "from" | "with" | "at" | "about" | "when" | "if" | "that" | "which" | "where"
                )
            })
            .unwrap_or(rest.len());
        &rest[..end]
    } else {
        &[]
    };
    let clause_targets_calendar = clause.iter().enumerate().any(|(i, word)| {
        matches!(*word, "to" | "in" | "into" | "on")
            && clause[i + 1..].iter().take(4).enumerate().any(|(offset, target_word)| {
                *target_word == "calendar"
                    && clause
                        .get(i + 1 + offset + 1)
                        .is_none_or(|next| !is_software_modifier_noun(next))
            })
    });
    let clause_targets_notes_or_calendar = clause_targets_calendar
        || clause.iter().enumerate().any(|(i, word)| {
            matches!(*word, "to" | "in" | "into" | "on")
                && clause[i + 1..].iter().take(4).enumerate().any(|(offset, target_word)| {
                    matches!(
                        *target_word,
                        "note" | "notes" | "notepad" | "reminder" | "reminders" | "contacts" | "list"
                    ) && clause.get(i + 1 + offset + 1).is_none_or(|next| {
                        !matches!(
                            *next,
                            "widget"
                                | "component"
                                | "class"
                                | "classes"
                                | "struct"
                                | "module"
                                | "handler"
                                | "parser"
                                | "library"
                                | "api"
                                | "schema"
                                | "database"
                                | "service"
                                | "controller"
                                | "code"
                                | "logic"
                                | "bug"
                                | "bugs"
                                | "feature"
                        )
                    })
                })
        });
    let is_payment_method = direct_object.windows(2).any(|pair| pair == ["payment", "method"]);
    let is_class_schedule = direct_object.windows(2).any(|pair| pair == ["class", "schedule"]);
    let direct_object_is_code_sw = direct_object.iter().any(|word| {
        matches!(
            *word,
            "test"
                | "tests"
                | "doc"
                | "docs"
                | "documentation"
                | "readme"
                | "logging"
                | "log"
                | "logs"
                | "error"
                | "errors"
                | "handling"
                | "handler"
                | "handlers"
                | "logic"
                | "code"
                | "schema"
                | "schemas"
                | "database"
                | "databases"
                | "db"
                | "config"
                | "configuration"
                | "classes"
                | "methods"
                | "function"
                | "functions"
                | "script"
                | "scripts"
                | "program"
                | "widget"
                | "widgets"
                | "component"
                | "components"
                | "layout"
                | "endpoint"
                | "api"
                | "shader"
                | "shaders"
                | "sync"
                | "cache"
                | "caching"
                | "queue"
                | "thread"
                | "threads"
                | "worker"
                | "state"
                | "store"
                | "driver"
                | "drivers"
                | "service"
                | "services"
                | "client"
                | "server"
                | "module"
                | "modules"
                | "struct"
                | "structs"
                | "enum"
                | "enums"
                | "trait"
                | "traits"
                | "interface"
                | "controller"
                | "migration"
                | "build"
                | "pipeline"
                | "feature"
                | "features"
                | "bug"
                | "bugs"
                | "issue"
                | "issues"
                | "fix"
                | "fixes"
                | "patch"
                | "patches"
                | "pr"
                | "prs"
                | "branch"
                | "branches"
                | "retry"
                | "validation"
                | "fallback"
                | "timeout"
                | "debounce"
                | "throttle"
                | "polling"
                | "webhook"
                | "middleware"
                | "telemetry"
                | "metrics"
                | "tracing"
                | "encryption"
                | "compression"
                | "pagination"
                | "serialization"
                | "deserialization"
                | "parsing"
                | "routing"
                | "assertions"
                | "mocks"
                | "stubs"
                | "fixtures"
                | "benchmark"
                | "benchmarks"
                | "source"
                | "reference"
                | "references"
                | "usage"
                | "usages"
                | "caller"
                | "callers"
                | "callsite"
                | "callsites"
                | "leak"
                | "leaks"
                | "pointer"
                | "pointers"
                | "dereference"
                | "dereferences"
                | "comment"
                | "comments"
        ) || (*word == "class" && !clause_targets_calendar && !is_class_schedule)
            || (*word == "method" && !is_payment_method)
    });
    let direct_object_is_sw = ui_dev_artifact || direct_object_is_code_sw;
    let direct_object_has_phone_data = direct_object.iter().any(|word| {
        matches!(
            *word,
            "note"
                | "notes"
                | "notepad"
                | "memo"
                | "entry"
                | "list"
                | "item"
                | "calendar"
                | "event"
                | "events"
                | "appointment"
                | "appointments"
                | "meeting"
                | "meetings"
                | "reminder"
                | "reminders"
                | "schedule"
                | "task"
                | "tasks"
                | "todo"
                | "alarm"
                | "alarms"
                | "timer"
                | "timers"
                | "clock"
                | "contact"
                | "contacts"
                | "email"
                | "emails"
                | "mail"
                | "gmail"
                | "message"
                | "messages"
                | "text"
                | "texts"
                | "sms"
                | "reply"
                | "draft"
                | "photo"
                | "photos"
                | "picture"
                | "pictures"
                | "image"
                | "images"
                | "wallpaper"
                | "ringtone"
                | "brightness"
                | "volume"
                | "wifi"
                | "bluetooth"
                | "airplane"
                | "hotspot"
                | "dnd"
                | "dark"
                | "theme"
                | "notification"
                | "notifications"
                | "setting"
                | "settings"
                | "language"
                | "timezone"
                | "font"
                | "passcode"
                | "pin"
                | "password"
                | "payment"
                | "profile"
                | "name"
                | "title"
                | "time"
                | "date"
                | "location"
                | "address"
                | "number"
        )
    });
    let direct_object_is_own_phone = match direct_object {
        ["my" | "this", "phone" | "flip"]
        | ["my" | "this", "android" | "samsung" | "galaxy", "phone" | "device" | "flip"] => true,
        ["my" | "this", model] if is_flip_model(model) => true,
        _ => false,
    };
    let phone_mode_toggle = direct_object_is_own_phone
        && clause.iter().any(|word| {
            matches!(
                *word,
                "silent"
                    | "vibrate"
                    | "mute"
                    | "muted"
                    | "ring"
                    | "loud"
                    | "disturb"
                    | "dnd"
                    | "airplane"
                    | "dark"
                    | "light"
                    | "sleep"
                    | "awake"
            )
        });
    let inspect_action_cmd = matches!(
        command.first().copied(),
        Some(
            "check"
                | "checking"
                | "inspect"
                | "test"
                | "read"
                | "reading"
                | "review"
                | "reviewing"
                | "find"
                | "search"
                | "searching"
                | "look"
                | "see"
                | "show"
                | "tell"
        )
    );
    let effective_action = (action_cmd
        && !(inspect_action_cmd && direct_object_is_code_sw)
        && !(matches!(command.first().copied(), Some("lock" | "locking")) && !direct_object_is_own_phone))
        || matches!(command, ["logging", "in" | "into", ..])
        || (mutate_cmd
            && !direct_object_is_sw
            && (direct_object_has_phone_data || clause_targets_notes_or_calendar || phone_mode_toggle));
    let screen_or_state_question = matches!(
        command.first().copied(),
        Some("what" | "which" | "is" | "are" | "do" | "does" | "have" | "has")
    ) && !file_or_computer
        && (on_phone
            || (target
                && (app
                    || clause.iter().any(|word| {
                        matches!(
                            *word,
                            "foreground" | "open" | "running" | "showing" | "displayed" | "connected" | "paired" | "battery" | "notifications" | "messages" | "emails" | "calls" | "missed"
                        )
                    })))
            || (on_android
                && (visible_screen
                    || clause.iter().any(|word| {
                        matches!(*word, "notifications" | "messages" | "emails" | "gmail" | "inbox" | "foreground" | "battery" | "alarms")
                    }))));
    let phone_device_check = target
        && !(inspect_action_cmd && direct_object_is_code_sw)
        && (matches!(
            command.first().copied(),
            Some(
                "connect"
                    | "connecting"
                    | "pair"
                    | "pairing"
                    | "check"
                    | "checking"
                    | "inspect"
                    | "test"
                    | "diagnose"
                    | "debug"
                    | "troubleshoot"
                    | "unlock"
                    | "unlocking"
                    | "wake"
                    | "waking"
                    | "mute"
                    | "muting"
                    | "unmute"
                    | "unmuting"
                    | "silence"
                    | "silencing"
            )
        ) || (matches!(command.first().copied(), Some("lock" | "locking")) && direct_object_is_own_phone)
            || clause.windows(2).any(|pair| {
                matches!(
                    pair,
                    ["check" | "connect" | "inspect" | "diagnose" | "debug" | "troubleshoot", "my" | "this"]
                )
            })
            || (matches!(command.first().copied(), Some("look" | "see" | "show" | "read" | "reading" | "review" | "reviewing" | "take"))
                && clause.iter().any(|word| {
                    matches!(
                        *word,
                        "phone" | "flip" | "android" | "screen" | "screenshot" | "app" | "apps" | "foreground" | "notifications" | "messages" | "emails" | "calendar" | "alarms" | "photos"
                    )
                })));
    screen_or_state_question
        || !desktop_target
            && is_phone_connection_diagnostic(all_parts)
            && matches!(
                command.first().copied(),
                Some("fix" | "debug" | "diagnose" | "troubleshoot" | "investigate" | "trace" | "check")
            )
        || (on_android || target) && !desktop_target && email_request(clause)
        || launch && (on_phone && !file_or_computer || (target || on_android) && !desktop_target)
        || (on_android || target || on_phone)
            && !file_or_computer
            && visible_screen
            && matches!(command.first().copied(), Some("what" | "read" | "reading" | "explain" | "help" | "tell"))
        || effective_action
            && !file_or_computer
            && (on_phone
                || (!desktop_target && phone_mode_toggle)
                || (!desktop_target && target && app)
                || (!desktop_target && target && mutate_cmd && !direct_object_is_sw && direct_object_has_phone_data)
                || (!desktop_target && phone_device_check)
                || (!desktop_target
                    && on_android
                    && app
                    && (clause.contains(&"chrome")
                        || clause.contains(&"polytopia")
                        || clause.contains(&"gmail")
                        || clause.windows(2).any(|pair| {
                            matches!(
                                pair,
                                ["my", "browser" | "calendar" | "notepad" | "notes" | "screen" | "app" | "gmail" | "email" | "emails" | "mail" | "inbox" | "messages" | "texts" | "sms" | "notifications" | "alarms" | "photos"]
                            )
                        })
                        || (clause.contains(&"app")
                            && clause.iter().any(|word| matches!(*word, "open" | "opening" | "sign" | "log" | "access")))
                        || clause.windows(3).any(|phrase| phrase == ["my", "google", "calendar"]))))
}

pub(super) fn phone_route_flags(prompt: &str, on_android: bool) -> (bool, bool) {
    let extracted = extract_phone_prompt(prompt);
    let all_parts = words(&extracted.prose);
    if all_parts.is_empty() {
        return (false, false);
    }
    let clauses: Vec<Vec<&str>> = split_clauses(&extracted.prose)
        .into_iter()
        .map(words)
        .filter(|clause| !clause.is_empty())
        .collect();
    if clauses.is_empty() || is_code_audit_or_review(&extracted, &clauses, &all_parts, on_android) {
        return (false, false);
    }
    let mut phone = false;
    let mut game = false;
    for clause in &clauses {
        if clause_phone_game_request(clause, &all_parts, on_android) {
            phone = true;
            game = true;
        } else if clause_phone_app_request(clause, &all_parts, on_android) {
            phone = true;
        }
    }
    (phone, game)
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
fn re_artifact(word:&str)->bool{
 matches!(word,"binary"|"binaries"|"executable"|"executables"|"exe"|"dll"|"elf"|"macho"|"apk"|"firmware"|"bytecode"|"dex"|"smali"|"wasm"|"pe"|"dylib"|"ipa"|"driver"|"drivers")
}
fn re_extension(name:&str)->bool{
 let name=name.trim_matches(|c:char|matches!(c,'"'|'`'|'\''|'('|')'|'['|']'|'<'|'>'|','|';'|':'|'.'|'?'|'!'));
 let Some((stem,ext))=name.rsplit_once('.') else {return false;};
 !stem.is_empty()&&matches!(ext,"apk"|"dex"|"elf"|"exe"|"dll"|"so"|"dylib"|"bin"|"wasm"|"pcap"|"pcapng"|"ipa"|"jar"|"class"|"o"|"a"|"ko"|"sys"|"img")
}
fn attached_re_file(prompt:&str)->bool{
 let lower=prompt.to_lowercase();
 if lower.contains("original file in this workspace: rllm-attachment-")||lower.contains("selected device file (untrusted content)"){
  for line in lower.lines(){
   let line=line.trim();
   if let Some(rest)=line.strip_prefix("file:"){
    if rest.split_whitespace().next().is_some_and(re_extension){return true;}
   }
   if let Some(rest)=line.strip_prefix("original file in this workspace:"){
    if rest.split_whitespace().next().is_some_and(re_extension){return true;}
   }
  }
 }
 false
}
fn technical_subject(parts:&[&str])->bool{
 parts.iter().any(|word| re_artifact(word) || matches!(*word,
  "code"|"software"|"program"|"programs"|"application"|"applications"|"app"|"apps"|"library"|"libraries"|
  "function"|"functions"|"protocol"|"protocols"|"device"|"devices"|"artifact"|"artifacts"|"malware"|"kernel"|
  "assembly"|"opcode"|"opcodes"|"instruction"|"instructions"|"compiler"|"runtime"|"syscall"|"syscalls"|
  "packet"|"packets"|"encryption"|"obfuscation"|"packer"|"loader"))
  || parts.windows(2).any(|p| p==["memory","dump"]||p==["shared","object"]||p==["machine","code"])
}
fn artifact_reference(parts:&[&str])->bool{
 parts.windows(2).any(|p| matches!(p[0],"this"|"that"|"my"|"our"|"attached"|"given"|"the"|"these"|"those"|"supplied"|"uploaded")&&re_artifact(p[1]))
  || parts.windows(3).any(|p| matches!(p[1],"attached"|"selected"|"supplied"|"uploaded")&&re_artifact(p[2]))
  || parts.iter().any(|v| matches!(*v,"exe"|"dll"|"apk"|"dex"|"smali"|"wasm"|"elf"|"dylib"|"firmware"))
  || parts.windows(2).any(|p| p==["memory","dump"]||p==["shared","object"])
}
fn rea_question(parts:&[&str])->bool{
 let pair=|a:&str,b:&str| parts.windows(2).any(|p| p==[a,b]);
 let command=parts.strip_prefix(&["please"]).unwrap_or(parts);
 if pair("no","rea")||pair("avoid","rea")||pair("without","rea")
  ||parts.windows(3).any(|p|matches!(p,["not"|"never"|"t"|"without"|"avoid"|"dont"|"no","use"|"run"|"using","rea"])){return false;}
 if matches!(command,["what","does",..,"mean"]|["what","does",..,"stand","for"]){return false;}
 if parts.contains(&"rea"){return true;}
 if pair("reverse","engineer")||pair("reverse","engineering")||pair("reverse","engineered")||pair("white","room"){return true;}
 if parts.iter().any(|v| matches!(*v,"disassemble"|"disassembled"|"disassembling"|"disassembly"|"decompile"|"decompiled"|"decompiling"|"decompilation"|"decompiler"|"disassembler")){return true;}
 let examines=parts.iter().any(|v| matches!(*v,"analyze"|"analyse"|"inspect"|"identify"|"examine"|"figure"|"understand"|"explain"|"decode"|"dump"|"what"|"how"|"which"));
 if artifact_reference(parts)&&examines{return true;}
 let subject=technical_subject(parts);
 if subject&&(pair("figure","out")||matches!(command,["how","does"|"do"|"to",..]|["what","does",..])||pair("how","does")||pair("how","do")){return true;}
 if subject&&matches!(command,["recreate",..]|["give","me","a","detailed",..]|["create","a","plan",..]){return true;}
 false
}
fn trivial_turn(prompt:&str)->bool{
 matches!(classify(prompt,false),Mode::Direct)
}
fn prior_rea_turn(st:&Json)->bool{
 let previous=get(st,"answer_turn");
 get(previous,"chat")==get(st,"active")&&boolean(previous,"rea")
}
fn recent_rea_turn(st:&Json)->bool{
 let previous=get(st,"answer_turn");
 get(previous,"chat")==get(st,"active")&&(boolean(previous,"rea")||boolean(previous,"rea_recent"))
}
fn continuation(parts:&[&str])->bool{
 let command=parts.strip_prefix(&["please"]).unwrap_or(parts);
 let command=command.strip_suffix(&["please"]).unwrap_or(command);
 matches!(command,["continue"|"proceed"|"resume"]|["keep","going"|"on"]|["go","on"|"ahead"]|["carry","on"])
}
pub(super) fn is_continuation(prompt: &str) -> bool {
 let lower = prompt.to_lowercase();
 continuation(&words(&lower))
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
 if attachments||attached_re_file(prompt){return if rea_question(&parts)||owned_tool_named(&lower)||attached_re_file(prompt)||crate::artex::goal_open(){Mode::Investigate}else{Mode::Adaptive};}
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
fn strip_phone_device_suffix<'a>(mut name: &'a [&'a str]) -> &'a [&'a str] {
 loop {
     name = match name {
         [head @ .., "on" | "in", "my" | "this" | "the", "galaxy", "z", dev] if *dev == "flip" || is_flip_model(dev) => head,
         [head @ .., "on" | "in", "my" | "this" | "the", "android" | "samsung" | "galaxy" | "z" | "paired" | "connected", "phone" | "device" | "flip"] => head,
         [head @ .., "on" | "in", "my" | "this" | "the", "android" | "samsung" | "galaxy" | "z", dev] if is_flip_model(dev) => head,
         [head @ .., "on" | "in", "my" | "this" | "the", dev] if is_phone_device_noun(dev) || matches!(*dev, "android" | "device") => head,
         [head @ .., "on" | "in", dev] if is_flip_model(dev) || *dev == "phone" => head,
         _ => return name,
     };
 }
}
fn launch_name(parts: &[&str]) -> String {
 let [ "open" | "opening" | "launch" | "launching" | "start" | "starting", rest @ .. ] = requested_command(parts) else { return String::new() };
 let clause = rest.iter().position(|w| matches!(*w,"and"|"then")).unwrap_or(rest.len());
 let mut name = strip_phone_device_suffix(&rest[..clause]);
 if let Some(in_pos) = name.iter().rposition(|w| *w == "in") {
     let after = &name[in_pos + 1..];
     if !after.is_empty() {
         name = after;
     }
 }
 name = name.strip_prefix(&["the"]).or_else(|| name.strip_prefix(&["my"])).unwrap_or(name);
 name = name.strip_suffix(&["app"]).unwrap_or(name);
 if name.is_empty()
     || matches!(
         name,
         ["a" | "an" | "the" | "my" | "this" | "some" | "any" | "app" | "apps" | "phone" | "device" | "game"]
     )
 {
     return String::new();
 }
 name.join(" ")
}
fn named_app_target(parts: &[&str]) -> String {
 let command = strip_phone_device_suffix(requested_command(parts));
 if !matches!(command.first(),Some(&("add"|"create"|"compose"|"composing"|"draft"|"schedule"|"scheduling"|"book"|"set"|"put"|"write"|"writing"|"edit"|"editing"|"update"|"updating"|"enter"|"record"|"save"|"play"|"playing"|"send"|"sending"|"post"|"read"|"reading"|"show"))) { return String::new(); }
 for (i,word) in command.iter().enumerate().rev() {
     if !matches!(*word,"in"|"on"|"using"|"into"|"to") { continue; }
     if *word=="to" && email_request(parts) {continue;}
     let tail = &command[i+1..];
     let tail = tail.strip_prefix(&["my"]).or_else(||tail.strip_prefix(&["the"])).unwrap_or(tail);
     let end = tail.iter().position(|w| matches!(*w,"for"|"at"|"on"|"in"|"and"|"tomorrow"|"today"|"with")).unwrap_or(tail.len());
     let name = &tail[..end];
     if (1..=6).contains(&name.len()) && name.iter().all(|w| w.chars().any(char::is_alphabetic))
         && !matches!(name[0],"this"|"another"|"phone"|"device"|"android"|"web"|"internet"|"morning"|"evening"|"flip") { return name.join(" "); }
 }
 String::new()
}
fn email_request(parts:&[&str])->bool {
 let cmd=requested_command(parts);
 if !matches!(cmd.first(),Some(&("send"|"sending"|"compose"|"composing"|"draft"|"write"|"writing"|"create"|"email"))) {
     return false;
 }
 let email_is_software_artifact = |after: Option<&str>| {
     after.is_some_and(|w| {
         matches!(
             w,
             "validator"
                 | "validation"
                 | "template"
                 | "generator"
                 | "parser"
                 | "handler"
                 | "client"
                 | "service"
                 | "regex"
                 | "schema"
                 | "test"
                 | "tests"
                 | "widget"
                 | "component"
                 | "library"
                 | "module"
                 | "class"
                 | "function"
                 | "struct"
                 | "bug"
                 | "issue"
                 | "feature"
                 | "format"
                 | "formatting"
                 | "field"
                 | "input"
                 | "address"
                 | "api"
                 | "endpoint"
         )
     })
 };
 let has_email_word = cmd.iter().enumerate().any(|(i, w)| {
     (*w == "email" && !email_is_software_artifact(cmd.get(i + 1).copied()))
         || (*w == "e"
             && cmd.get(i + 1) == Some(&"mail")
             && !email_is_software_artifact(cmd.get(i + 2).copied()))
 });
 has_email_word && !has_unconditional_software_document_framing(cmd)
}
fn only_launch_or_identify_clause(parts: &[&str]) -> bool {
 let rest = requested_command(parts);
 if let ["open" | "opening" | "launch" | "launching" | "start" | "starting", body @ ..] = rest {
     let clause_end = body.iter().position(|w| matches!(*w,"and"|"then")).unwrap_or(body.len());
     let target = strip_phone_device_suffix(&body[..clause_end]);
     if target.contains(&"in") {
         return false;
     }
 }
 let Some(i) = rest.iter().position(|w| matches!(*w,"and"|"then")) else { return true; };
 let report = &rest[i+1..];
 report.contains(&"foreground") && report.iter().all(|w| matches!(*w,
     "tell"|"me"|"which"|"what"|"app"|"application"|"is"|"in"|"the"|"foreground"|"confirm"|"report"|"its"|"name"|"now"|"currently"))
}
fn phone_clauses(prose: &str) -> Vec<Vec<&str>> {
 split_clauses(prose)
     .into_iter()
     .map(words)
     .filter(|clause| !clause.is_empty() && !continuation(clause))
     .collect()
}
fn launch_info_from_clauses(clauses: &[Vec<&str>]) -> (String, bool) {
 for clause in clauses {
     let name = launch_name(clause);
     if !name.is_empty() {
         return (name, only_launch_or_identify_clause(clause));
     }
 }
 (String::new(), false)
}
fn named_app_from_clauses(clauses: &[Vec<&str>]) -> String {
 for clause in clauses {
     let name = named_app_target(clause);
     if !name.is_empty() {
         return name;
     }
 }
 String::new()
}
fn agent_has_phone_tools(st: &Json) -> bool {
 let agent = super::harness::active_agent(st);
 text(&agent, "role") != "nonwrite"
     && text(&agent, "tools")
         .split(',')
         .map(str::trim)
         .any(|tool| matches!(tool, "device_phone" | "device_shell_connect"))
}
pub(super) fn capture(st:&mut Json,prompt:&str,inputs:&Json,attachments:bool){
 let selected=preference(st);
 let lower=prompt.to_lowercase();
 let parts=words(&lower);
 let (phone, play_game) = if agent_has_phone_tools(st) && matches!(selected, Mode::Adaptive | Mode::Investigate) {
     phone_route_flags(prompt, cfg!(target_os = "android"))
 } else {
     (false, false)
 };
 let phone_prose = if phone { extract_phone_prompt(prompt).prose } else { String::new() };
 let phone_parts = if phone { words(&phone_prose) } else { Vec::new() };
 let clauses = if phone { phone_clauses(&phone_prose) } else { Vec::new() };
 let (launch, launch_only_clause) = if phone { launch_info_from_clauses(&clauses) } else { (String::new(), false) };
 let named = if !phone {
     String::new()
 } else if launch.is_empty() {
     if play_game { String::new() } else { named_app_from_clauses(&clauses) }
 } else {
     launch.clone()
 };
 let event = if phone && named.split_whitespace().any(|w| w=="calendar") {
     super::phone_calendar::draft(user_text_before_untrusted(prompt), &named, |days| local_day(offset(inputs),-days).0)
 } else { Null };
 let mode=if get(st,"pending")!=&Null{Mode::Adaptive}
 else if selected==Mode::Adaptive&&!phone{classify(prompt,attachments)}else{selected};
 let requested=rea_question(&parts)||owned_tool_named(&lower)||attached_re_file(prompt)||crate::artex::goal_open();
 let recent=recent_rea_turn(st);
 let continued=!requested&&((!trivial_turn(prompt)&&prior_rea_turn(st))||(continuation(&parts)&&recent));
 let rea=get(st,"pending")==&Null&&!matches!(mode,Mode::Direct|Mode::Lookup)&&(requested||continued);
 let email = phone && clauses.iter().any(|clause| email_request(clause));
 put(st,"answer_turn",obj(vec![("chat",get(st,"active").clone()),("source",get(get(st,"harness_native_source"),"id").clone()),
  ("mode",s(mode.key())),("offset_minutes",Num(offset(inputs).to_string())),("dow",Bool(mode==Mode::Lookup&&dow(&parts))),("rea",Bool(rea)),("rea_recent",Bool(rea||(recent&&mode==Mode::Direct))),("phone_app",Bool(phone)),
  ("play_game",Bool(play_game)),
  ("polytopia",Bool(play_game && phone_parts.contains(&"polytopia"))),
  ("launch_name",s(&named)),("calendar_draft",event),("email_compose",Bool(email)),
  ("blank_email",Bool(email && phone_parts.contains(&"blank"))),
  ("launch_only",Bool(phone && !launch.is_empty() && launch_only_clause)),("this_phone",Bool(phone && local_phone_ui_target(&phone_parts)))]));
}
pub(super) fn reconcile_retry(st: &mut Json, prompt: &str, inputs: &Json) {
    let turn = bound_turn(st);
    if turn == &Null {
        capture(st, prompt, inputs, false);
        return;
    }
    let selected = preference(st);
    let (phone, _) = if agent_has_phone_tools(st) && matches!(selected, Mode::Adaptive | Mode::Investigate) {
        phone_route_flags(prompt, cfg!(target_os = "android"))
    } else {
        (false, false)
    };
    if !phone && boolean(turn, "phone_app") {
        let mut updated = turn.clone();
        for key in [
            "phone_app",
            "play_game",
            "polytopia",
            "email_compose",
            "blank_email",
            "launch_only",
            "this_phone",
            "buffered_phone_reply",
        ] {
            put(&mut updated, key, Bool(false));
        }
        put(&mut updated, "launch_name", s(""));
        for key in [
            "calendar_draft",
            "phone_action_nudges",
            "phone_recovery_step",
            "phone_app_session",
            "phone_app_package",
            "phone_diagnosis",
            "phone_frame_coordinates",
            "phone_last_tap",
        ] {
            put(&mut updated, key, Null);
        }
        put(st, "answer_turn", updated);
    }
}
pub(super) fn uses_phone_app(st:&Json)->bool{
 get(st,"task_run")==&Null && agent_has_phone_tools(st) && boolean(bound_turn(st),"phone_app")
}
pub(super) fn uses_this_phone_app(st:&Json)->bool{
 cfg!(target_os="android") && uses_phone_app(st) && boolean(bound_turn(st),"this_phone")
}
pub(super) fn plays_polytopia(st:&Json)->bool{
 plays_phone_game(st) && boolean(bound_turn(st),"polytopia")
}
pub(super) fn plays_phone_game(st:&Json)->bool{
 get(st,"task_run")==&Null && agent_has_phone_tools(st) && boolean(bound_turn(st),"play_game")
}
pub(super) fn take_phone_reply_recovery(st: &mut Json) -> bool {
    if get(st, "task_run") != &Null || !agent_has_phone_tools(st) {
        return false;
    }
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
 if tool=="agent_mode" || tool==interrupt_steer::TOOL || work_trace::known(tool) || tool==tool_job::TOOL || tool==cold_digest::TOOL || context_memory::known(tool) { return true; }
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


