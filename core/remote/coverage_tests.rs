//! Coverage gate: every action the RLLM core dispatches must be controllable
//! remotely. The vocabulary is read from the core sources themselves, so a new
//! core action without a remote command, screen or declared host callback
//! fails this test.

use super::*;
use std::collections::BTreeSet;

/// Variables the core dispatchers compare the action name against.
const VARS: &[&str] = &["action", "a", "requested_action", "act", "name", "event"];

fn body_at(src: &str, start: usize) -> &str {
    let Some(i) = src[start..].find('{') else { return "" };
    span(src, start + i).map(|(o, c)| &src[o..=c]).unwrap_or("")
}

/// Index of the bracket matching the one at `open`, skipping strings and chars.
fn span(src: &str, open: usize) -> Option<(usize, usize)> {
    let b = src.as_bytes();
    let (o, c) = match b[open] { b'{' => (b'{', b'}'), b'(' => (b'(', b')'), b'[' => (b'[', b']'), _ => return None };
    let (mut depth, mut k) = (0i32, open);
    while k < b.len() {
        let ch = b[k];
        if ch == b'"' {
            k += 1;
            while k < b.len() && b[k] != b'"' { if b[k] == b'\\' { k += 1; } k += 1; }
        } else if ch == b'\'' && k + 2 < b.len() && (b[k + 2] == b'\'' || b[k + 1] == b'\\') {
            k += 1;
            while k < b.len() && b[k] != b'\'' { if b[k] == b'\\' { k += 1; } k += 1; }
        } else if ch == o { depth += 1; }
        else if ch == c { depth -= 1; if depth == 0 { return Some((open, k)); } }
        k += 1;
    }
    None
}

fn lit_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 64 && l.starts_with(|c: char| c.is_ascii_lowercase())
        && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == ':')
}

/// String literals directly in `region` (not nested inside calls/guards deeper than `max_depth`).
fn literals_top(region: &str) -> Vec<String> {
    let b = region.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut k = 0;
    while k < b.len() {
        let ch = b[k];
        if ch == b'"' {
            let s = k + 1; k += 1;
            while k < b.len() && b[k] != b'"' { if b[k] == b'\\' { k += 1; } k += 1; }
            if depth == 0 { let l = &region[s..k.min(region.len())]; if lit_ok(l) { out.push(l.to_string()); } }
        } else if ch == b'(' || ch == b'[' || ch == b'{' { depth += 1; }
        else if ch == b')' || ch == b']' || ch == b'}' { depth -= 1; }
        else if depth == 0 && (region[k..].starts_with("if ") || region[k..].starts_with("=>")) { break; }
        k += 1;
    }
    out
}

fn ident_before(src: &str, end: usize) -> &str {
    let b = src.as_bytes();
    let mut s = end;
    while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') { s -= 1; }
    &src[s..end]
}

fn scan(region: &str, actions: &mut BTreeSet<String>, prefixes: &mut BTreeSet<String>) {
    let b = region.as_bytes();
    // 1. matches!(VAR, ...)
    let mut from = 0;
    while let Some(k) = region[from..].find("matches!(") {
        let at = from + k + "matches!".len();
        if let Some((o, c)) = span(region, at) {
            let inner = &region[o + 1..c];
            if let Some((var, rest)) = inner.split_once(',') {
                let var = var.trim().trim_start_matches('&').trim_end_matches(".as_str()");
                if VARS.contains(&var) { for l in literals_top(rest) { actions.insert(l); } }
            }
        }
        from = at;
    }
    // 2. VAR=="x" and "x"==VAR
    for (k, _) in region.match_indices("==") {
        let left = region[..k].trim_end();
        let right = region[k + 2..].trim_start();
        if right.starts_with('"') && VARS.contains(&ident_before(left, left.len())) {
            if let Some(e) = right[1..].find('"') { let l = &right[1..1 + e]; if lit_ok(l) { actions.insert(l.to_string()); } }
        }
    }
    // 3. [..].contains(&VAR)
    for (k, _) in region.match_indices("].contains(&") {
        let rest = &region[k + "].contains(&".len()..];
        let var: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if !VARS.contains(&var.as_str()) { continue; }
        // find matching '['
        let mut depth = 0; let mut s = k;
        loop { match b[s] { b']' => depth += 1, b'[' => { depth -= 1; if depth == 0 { break; } } _ => {} } if s == 0 { break; } s -= 1; }
        for l in literals_top(&region[s + 1..k]) { actions.insert(l); }
    }
    // 4. match VAR { arms }
    let mut from = 0;
    while let Some(k) = region[from..].find("match ") {
        let at = from + k + 6;
        let head: String = region[at..].chars().take_while(|c| *c != '{').collect();
        let var = head.trim().trim_end_matches(".as_str()").trim_start_matches('&');
        if VARS.contains(&var) {
            let open = at + head.len();
            if let Some((o, c)) = span(region, open) {
                let body = &region[o + 1..c];
                // arm starts: beginning, or after ',' / '}' at depth 0
                let bb = body.as_bytes();
                let mut depth = 0i32; let mut q = 0;
                let mut arm_starts = vec![0usize];
                while q < bb.len() {
                    let ch = bb[q];
                    if ch == b'"' { q += 1; while q < bb.len() && bb[q] != b'"' { if bb[q] == b'\\' { q += 1; } q += 1; } }
                    else if ch == b'(' || ch == b'[' || ch == b'{' { depth += 1; }
                    else if ch == b')' || ch == b']' || ch == b'}' { depth -= 1; if depth == 0 && ch == b'}' { arm_starts.push(q + 1); } }
                    else if ch == b',' && depth == 0 { arm_starts.push(q + 1); }
                    q += 1;
                }
                                for s in arm_starts {
                    if s >= body.len() { continue; }
                    let mut arm = body[s..].trim_start();
                    while arm.starts_with("//") {
                        arm = arm.split_once('\n').map(|(_, rest)| rest).unwrap_or("").trim_start();
                    }
                    if arm.starts_with('"') {
                        let pat_end = arm.find("=>").unwrap_or(0);
                        for l in literals_top(&arm[..pat_end]) { actions.insert(l); }
                    }
                }
            }
        }
        from = at;
    }
    // 5. VAR.strip_prefix("x") / VAR.starts_with("x")
    for pat in [".strip_prefix(\"", ".starts_with(\""] {
        for (k, _) in region.match_indices(pat) {
            if VARS.contains(&ident_before(region, k)) {
                let rest = &region[k + pat.len()..];
                if let Some(e) = rest.find('"') { let l = &rest[..e]; if lit_ok(l) { prefixes.insert(l.to_string()); } }
            }
        }
    }
}

/// The dispatched vocabulary: every module's `handles` admission list and the
/// application dispatcher body.
pub(super) fn vocabulary() -> (BTreeSet<String>, BTreeSet<String>) {
    let dir = std::path::Path::new(file!()).parent().unwrap().parent().unwrap();
    let mut actions = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).collect();
    files.sort();
    for p in files {
        if p.extension().map(|e| e != "rs").unwrap_or(true) {
            continue;
        }
        let src = std::fs::read_to_string(&p).unwrap();
        let mut from = 0;
        while let Some(k) = src[from..].find("fn handles(") {
            let at = from + k;
            scan(body_at(&src, at), &mut actions, &mut prefixes);
            from = at + 10;
        }
    }
    let app = std::fs::read_to_string(dir.join("application.rs")).unwrap();
    let start = app.find("fn event_inner_with_completion").unwrap();
    scan(body_at(&app, start), &mut actions, &mut prefixes);
    (actions, prefixes)
}

fn covered(name: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| {
        if let Some(prefix) = p.strip_suffix('*') {
            name.starts_with(prefix)
        } else {
            *p == name
        }
    })
}

/// Literals the scanner sees in dispatch code that are not actions: input
/// field values, purposes and kinds compared in the same expressions.
const NOT_ACTIONS: &[(&str, &str)] = &[];

#[test]
fn every_core_action_is_remotely_controllable() {
    let (actions, prefixes) = vocabulary();
    assert!(actions.len() > 400, "vocabulary scan broke: {} actions", actions.len());
    let mut patterns: Vec<&str> = Vec::new();
    for a in areas() {
        for c in a.commands {
            patterns.extend(c.covers.iter().copied());
        }
        patterns.extend(a.views.iter().copied());
        patterns.extend(a.internal.iter().map(|(n, _)| *n));
    }
    patterns.extend(NOT_ACTIONS.iter().map(|(n, _)| *n));
    let missing: Vec<&String> = actions.iter().filter(|a| !covered(a, &patterns)).collect();
    let missing_families: Vec<&String> = prefixes
        .iter()
        .filter(|p| !patterns.iter().any(|q| q.strip_suffix('*') == Some(p.as_str()) || covered(p, &patterns)))
        .collect();
    assert!(
        missing.is_empty() && missing_families.is_empty(),
        "{} actions and {} families have no remote control:\n{}\nfamilies: {}",
        missing.len(),
        missing_families.len(),
        missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "),
        missing_families.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ")
    );
}

#[test]
fn command_ids_are_unique_and_namespaced() {
    let mut seen = BTreeSet::new();
    for a in areas() {
        for c in a.commands {
            assert!(c.id.starts_with(&format!("{}.", a.id)), "{} is not in area {}", c.id, a.id);
            assert!(seen.insert(c.id), "duplicate command {}", c.id);
            assert!(!c.covers.is_empty(), "{} covers no core action", c.id);
        }
    }
}

#[test]
fn every_choice_parameter_offers_options_on_a_fresh_host() {
    let st = fresh_state();
    let cat = catalog(&st);
    assert_eq!(get(&cat, "version"), &Num(VERSION.to_string()));
    for a in array(&cat, "areas") {
        for c in array(&a, "commands") {
            for p in array(&c, "params") {
                let kind = get(&p, "kind");
                if text(kind, "type") == "choice" && boolean(&p, "required") {
                    let id = text(&c, "id");
                    // Record pickers are legitimately empty until a record exists.
                    if !array(kind, "options").is_empty() || text(&p, "key").ends_with("index") || text(&p, "key") == "id" || text(&p, "key") == "chat" {
                        continue;
                    }
                    panic!("{id}.{} has no options", text(&p, "key"));
                }
            }
        }
    }
}

/// Secrets placed anywhere in state never appear in the snapshot or catalog.
#[test]
fn snapshot_and_catalog_never_carry_secrets() {
    let mut st = fresh_state();
    let marker = "SECRET-7f3a9c";
    put(&mut st, "profiles", Arr(vec![obj(vec![("name", s("p")), ("endpoint", s("https://e")), ("model", s("m")), ("key", s(marker))])]));
    put(&mut st, "gateway", obj(vec![("token", s(marker)), ("port", Num("8080".into()))]));
    put(&mut st, "drive", obj(vec![("url", s("https://d")), ("password", s(marker)), ("key", s(marker))]));
    put(&mut st, "web", obj(vec![("key", s(marker))]));
    put(&mut st, "server_monitor", obj(vec![("url", s("https://m")), ("key", s(marker))]));
    put(&mut st, "task_host", obj(vec![("key", s(marker)), ("devices", Arr(vec![obj(vec![("id", s("d")), ("name", s("n")), ("key", s(marker))])]))]));
    put(&mut st, "linked_hosts", Arr(vec![obj(vec![("name", s("h")), ("ip", s("10.0.0.2")), ("key", s(marker))])]));
    put(&mut st, "phone_pairing_code", s(marker));
    let snap = snapshot(&st).string();
    assert!(!snap.contains(marker), "snapshot leaked a secret");
    assert!(!catalog(&st).string().contains(marker), "catalog leaked a secret");
}

#[test]
fn every_screen_renders_on_a_fresh_host() {
    let st = fresh_state();
    let cat = catalog(&st);
    let snap = snapshot(&st);
    for (i, a) in areas().iter().enumerate() {
        let area_cat = array(&cat, "areas")[i].clone();
        let data = get(get(&snap, a.id), "data").clone();
        let ui = (a.screen)(&Screen { data: &data, catalog: &area_cat, view: &obj(vec![]) });
        assert!(get(&ui, "title") != &Null, "{} screen has no title", a.id);
    }
}

#[test]
fn controller_shortcuts_reference_real_commands() {
    let dir = std::path::Path::new(file!()).parent().unwrap().parent().unwrap();
    let src = std::fs::read_to_string(dir.join("remote_controller.rs")).unwrap();
    let mut checked = 0usize;
    for prefix in ["rc_form:", "rc_call:", "rc_pick:"] {
        let mut from = 0;
        while let Some(k) = src[from..].find(prefix) {
            let start = from + k + prefix.len();
            let rest = &src[start..];
            let end = rest.find(['"', '?', ':', ' ']).unwrap_or(rest.len());
            let id = &rest[..end];
            if id.contains('.') {
                assert!(find(id).is_some(), "remote_controller references unknown command {id}");
                checked += 1;
            }
            from = start;
        }
    }
    assert!(checked >= 8, "expected controller shortcuts to be checked, got {checked}");
}

pub(super) fn fresh_state() -> Json {
    let out = super::super::event(&obj(vec![
        ("state", Null),
        ("action", s("resume")),
        ("inputs", obj(vec![])),
        ("root", s("")),
    ]));
    match out {
        Ok(v) => get(&v, "state").clone(),
        Err(_) => obj(vec![("version", Num("1".into()))]),
    }
}
