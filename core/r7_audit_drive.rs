//! Independent audit driver for the R7 role-surface change. Audit scratch, not product source.
include!("lib.rs");

const TASK: &str = "count the north markers";
const TOOLS: &str = "service,delegate,list,read,search,write,acquire,inspect,compare,observations,hypotheses,experiments,reconstruct,capture,web_read,web_search,mcp,script_check,script_run,self_build,rea";
const STANDING: [&str; 4] = [
    "AUDIT7-SYS-STANDING",
    "AUDIT7-GUARD-STANDING",
    "AUDIT7-MEM-STANDING",
    "AUDIT7-TOOL-STANDING",
];
const DEMAND: [&str; 4] = [
    "AUDIT7-SKILL-DEMAND",
    "AUDIT7-SUB-DEMAND",
    "AUDIT7-SCRIPT-DEMAND",
    "AUDIT7-PLUGIN-DEMAND",
];
const ROLES: [&str; 8] = [
    "surfaces/system-prompt.txt",
    "surfaces/guardrails.txt",
    "surfaces/memory.txt",
    "surfaces/tool-guidance.txt",
    "surfaces/skills/sable.txt",
    "surfaces/subagents/quay.txt",
    "surfaces/scripts/dock.txt",
    "surfaces/plugins/read.txt",
];
const BODIES: [&str; 8] = [
    "AUDIT7-SYS-STANDING",
    "AUDIT7-GUARD-STANDING",
    "AUDIT7-MEM-STANDING",
    "AUDIT7-TOOL-STANDING",
    "AUDIT7-SKILL-DEMAND",
    "AUDIT7-SUB-DEMAND",
    "AUDIT7-SCRIPT-DEMAND",
    "AUDIT7-PLUGIN-DEMAND",
];
const CONSULT: &str = "Answer the task in plain text. No JSON and no tools.";
const VERIFY: &str = "You check another model's answer for the treating physician. The first line is AGREE or DISAGREE. Then plain sentences naming what you would change. No JSON, no tools, and no disclaimer that you are an AI.";
const CATALOG_LINES: [&str; 11] = [
    "Available operations for this agent:",
    "read(path).",
    "list(path).",
    "write(path,content).",
    "search(path,query).",
    "inspect(path) observes",
    "compare(path,other) compares",
    "script_check(path).",
    "script_run(path).",
    "self_build(path,content",
    "acquire(source,output,note) reads",
];

fn insert_field(target: &mut Json, key: &str, value: Json) {
    if let Obj(fields) = target {
        fields.insert(key.to_string(), value);
    }
}

fn grab(value: &Json, key: &str) -> String {
    match value.get(key) {
        Ok(item) => item.text().unwrap_or("").to_string(),
        Err(_) => String::new(),
    }
}

fn child(value: &Json, key: &str) -> Json {
    match value.get(key) {
        Ok(item) => item.clone(),
        Err(_) => Null,
    }
}

fn with_run(state: &mut Json, change: impl FnOnce(&mut Json)) {
    let mut run = child(state, "task_run");
    change(&mut run);
    insert_field(state, "task_run", run);
}

fn plain_agent() -> Json {
    obj(vec![
        ("name", s("audit-agent")),
        ("model", s("primary")),
        ("instructions", s("the incumbent instructions text")),
        ("tools", s(TOOLS)),
    ])
}

fn base_state(ws: &str) -> Json {
    let profile = obj(vec![
        ("name", s("audit")),
        ("protocol", s("local")),
        ("model", s("audit-model")),
        ("endpoint", s("http://127.0.0.1:9/api/chat")),
        ("agent_role", s("both")),
        ("streams", Num("1".into())),
        ("stream", Bool(false)),
        ("plain", Bool(true)),
    ]);
    let chat = obj(vec![
        ("id", s("c1")),
        ("messages", Arr(vec![])),
        ("desktop_agent_task", Bool(false)),
    ]);
    obj(vec![
        ("version", Num("1".into())),
        ("connection_revision", Num("1".into())),
        ("page", s("chat")),
        ("theme", s("dark")),
        ("capability_mode", s("assisted")),
        ("selected", Num("0".into())),
        ("agent_selected", Num("0".into())),
        ("active", s("c1")),
        ("approval_root", s(ws)),
        ("profiles", Arr(vec![profile])),
        ("agents", Arr(vec![plain_agent()])),
        ("chats", Arr(vec![chat])),
        ("instructions", s("")),
    ])
}

fn run_with(ws: &str, phase: &str, extra: Vec<(&str, Json)>) -> Json {
    let mut run = obj(vec![
        ("mode", s("refine")),
        ("phase", s(phase)),
        ("task", s(TASK)),
        ("workspace", s(ws)),
        ("agent", plain_agent()),
        ("chat", s("c1")),
    ]);
    for (key, value) in extra {
        insert_field(&mut run, key, value);
    }
    run
}

fn system_of(messages: &[Json]) -> String {
    for message in messages {
        if grab(message, "role") == "system" {
            return grab(message, "content");
        }
    }
    String::new()
}

fn standing_only(text: &str) -> bool {
    STANDING.iter().all(|mark| text.contains(mark)) && DEMAND.iter().all(|mark| !text.contains(mark))
}

fn after_accept(text: &str) -> bool {
    text.contains("AUDIT7-MEM-ACCEPTED")
        && text.contains(STANDING[0])
        && text.contains(STANDING[1])
        && text.contains(STANDING[3])
        && !text.contains(STANDING[2])
        && DEMAND.iter().all(|mark| !text.contains(mark))
}

fn evaluated(phase: &str, ws: &str) -> Json {
    let evaluation = obj(vec![("task", s("name the south markers"))]);
    run_with(ws, phase, vec![("evaluation", evaluation)])
}

fn only_demand(text: &str, want: &str) -> bool {
    text.contains(want) && DEMAND.iter().all(|mark| *mark == want || !text.contains(mark))
}

fn catalog_lines(text: &str) -> bool {
    CATALOG_LINES.iter().all(|line| text.contains(line))
}

fn local_http(reply: &str) -> String {
    let body = obj(vec![
        ("message", obj(vec![("content", s(reply))])),
        ("done", Bool(true)),
    ])
    .string();
    let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    network::b64(raw.as_bytes())
}

fn drive(state: &Json, action: &str, inputs: Json, root: &str) -> Result<Json> {
    application::event(&obj(vec![
        ("state", state.clone()),
        ("action", s(action)),
        ("inputs", inputs),
        ("root", s(root)),
    ]))
}

fn net(state: &Json, ticket: &str, reply: &str, root: &str) -> Result<Json> {
    drive(
        state,
        "network_result",
        obj(vec![
            ("purpose", s("model")),
            ("model_ticket", s(ticket)),
            ("data", s(&local_http(reply))),
        ]),
        root,
    )
}

fn phase_of(state: &Json) -> String {
    let run = child(state, "task_run");
    if run != Null {
        grab(&run, "phase")
    } else {
        grab(&child(state, "refinement_pending"), "phase")
    }
}

fn note_of(state: &Json) -> String {
    let run = child(state, "task_run");
    if run != Null {
        grab(&run, "round_note")
    } else {
        grab(&child(state, "refinement_pending"), "round_note")
    }
}

fn explain(state: &Json) -> String {
    let run = child(state, "task_run");
    let pending = child(state, "refinement_pending");
    format!(
        "notice={} dialog={} phase={} round_note={} ledger_error={} pending_error={}",
        grab(state, "notice"),
        grab(state, "dialog"),
        phase_of(state),
        note_of(state),
        grab(&run, "edit_ledger_error"),
        grab(&pending, "edit_ledger_error")
    )
}

fn role_file(ws: &std::path::Path, index: usize) -> std::path::PathBuf {
    ws.join(ROLES[index])
}

fn snap_roles(ws: &std::path::Path) -> Vec<Vec<u8>> {
    (0..8).map(|index| std::fs::read(role_file(ws, index)).unwrap_or_default()).collect()
}

fn harness_file(ws: &std::path::Path) -> std::path::PathBuf {
    ws.join("rllm-harness.txt")
}

fn files_hold(ws: &std::path::Path, needle: &str) -> bool {
    if std::fs::read(harness_file(ws)).unwrap_or_default().windows(needle.len()).any(|w| w == needle.as_bytes()) {
        return true;
    }
    (0..8).any(|index| {
        std::fs::read(role_file(ws, index)).unwrap_or_default().windows(needle.len()).any(|w| w == needle.as_bytes())
    })
}

fn same_snap(ws: &std::path::Path, snap: &[Vec<u8>], harness: &[u8]) -> bool {
    snap_roles(ws) == snap && std::fs::read(harness_file(ws)).unwrap_or_default() == harness
}

fn git_at(dir: &std::path::Path, args: &[&str]) -> Result<std::process::Output> {
    std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Audit")
        .env("GIT_AUTHOR_EMAIL", "audit@localhost")
        .env("GIT_COMMITTER_NAME", "Audit")
        .env("GIT_COMMITTER_EMAIL", "audit@localhost")
        .output()
        .map_err(|error| error.to_string())
}

fn git_ok(dir: &std::path::Path, args: &[&str]) -> Result<()> {
    let output = git_at(dir, args)?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "git {args:?} failed: {} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    ))
}

fn wipe(path: &std::path::Path) {
    if !path.exists() {
        return;
    }
    if std::fs::remove_dir_all(path).is_ok() {
        return;
    }
    let _ = std::process::Command::new("cmd").args(["/C", "rmdir", "/S", "/Q"]).arg(path).status();
}

fn seed_workspace(ws: &std::path::Path) -> Result<()> {
    for (index, body) in BODIES.iter().enumerate() {
        let path = role_file(ws, index);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(&path, body.as_bytes()).map_err(|error| error.to_string())?;
    }
    std::fs::write(ws.join("dock.sh"), b"").map_err(|error| error.to_string())?;
    git_ok(ws, &["init"])?;
    git_ok(ws, &["config", "core.autocrlf", "false"])?;
    git_ok(ws, &["config", "commit.gpgsign", "false"])?;
    let mut add = vec!["add", "--"];
    add.extend_from_slice(&ROLES);
    add.push("dock.sh");
    git_ok(ws, &add)?;
    git_ok(ws, &["-c", "user.name=Audit", "-c", "user.email=audit@localhost", "commit", "-m", "audit seed"])?;
    Ok(())
}

struct Gate {
    fails: Vec<String>,
}

impl Gate {
    fn observe(&mut self, name: &str, result: std::result::Result<bool, String>) {
        match result {
            Ok(true) => println!("OBSERVE {name} ok"),
            Ok(false) => {
                println!("OBSERVE {name} FAIL");
                self.fails.push(name.into());
            }
            Err(error) => {
                println!("OBSERVE {name} FAIL {error}");
                self.fails.push(name.into());
            }
        }
    }
}

fn load_system(state: &Json) -> Result<String> {
    let messages = application::load_component_messages(state, vec![obj(vec![("role", s("system")), ("content", s("audit seed"))])])?;
    Ok(system_of(&messages))
}

/// The expected value of a phrase check is itself leaked by the candidate, so the
/// round carries a SHA-256 check whose expected value is not text the reply holds.
fn open_propose(base: &Json, ws: &str, part: &str) -> Result<(Json, String)> {
    let opened = drive(base, "refine", obj(vec![("task", s(TASK))]), ws)?;
    let mut state = child(&opened, "state");
    let expected = rrsi::digest(part.as_bytes());
    with_run(&mut state, |run| {
        insert_field(
            run,
            "response_checks",
            obj(vec![("method", s("sha256")), ("expected", s(&expected))]),
        );
    });
    let ticket = grab(&child(&opened, "effect"), "model_ticket");
    if ticket.is_empty() {
        return Err(format!("refine produced no ticket {}", explain(&state)));
    }
    let based = net(&state, &ticket, "the baseline answer", ws)?;
    state = child(&based, "state");
    let next = grab(&child(&based, "effect"), "model_ticket");
    if phase_of(&state) != "propose" || next.is_empty() {
        return Err(format!("baseline did not reach propose {}", explain(&state)));
    }
    Ok((state, next))
}

fn stall_ledger(run_digest: &str) -> Result<String> {
    let rows = [
        ("memory", 1u64, "memory-before", "memory-after"),
        ("prompt", 2, "prompt-before", "prompt-after"),
        ("guardrails", 3, "guard-before", "guard-after"),
    ];
    let mut document = String::new();
    for (component, round, before, after) in rows {
        let edit = rrsi::edit(
            component,
            "hold",
            &rrsi::diff_digest(before, after),
            0,
            0,
            1,
            1,
            "accepted",
            round,
            run_digest,
        )?;
        let outcome = rrsi::append_document(&document, &edit, run_digest)?;
        document = field(&outcome, "document")?.to_string();
    }
    Ok(document)
}

/// One full accepted round on a seeded workspace. Returns the settled state.
fn accept_round(ws: &str, part: &str, count: usize) -> Result<(Json, Vec<Vec<u8>>, Vec<u8>)> {
    let (mut state, ticket) = open_propose(&base_state(ws), ws, part)?;
    let mut pooled = String::from("candidates: ");
    pooled.push_str(&count.to_string());
    pooled.push('\n');
    let mut parts = Vec::new();
    for _ in 0..count {
        parts.push(part);
    }
    pooled.push_str(&parts.join("\n---\n"));
    let settled = net(&state, &ticket, &pooled, ws)?;
    state = child(&settled, "state");
    let pending = child(&state, "refinement_pending");
    if pending == Null {
        let run = child(&state, "task_run");
        let ledger = grab(&run, "edit_ledger");
        let mut decisions = Vec::new();
        let mut rest = ledger.as_str();
        while let Some(at) = rest.find("\"decision\":\"") {
            let tail = &rest[at + 12..];
            let end = tail.find('"').unwrap_or(tail.len());
            decisions.push(tail[..end].to_string());
            rest = &tail[end..];
        }
        eprintln!(
            "DEBUG phase={} kept={} note={} ledger_error={} decisions={:?} error={}",
            grab(&run, "phase"),
            grab(&run, "incumbent_kept"),
            grab(&run, "round_note"),
            grab(&run, "edit_ledger_error"),
            decisions,
            grab(&run, "workspace")
        );
        return Err(format!("no settled round {}", explain(&state)));
    }
    Ok((state, snap_roles(&std::path::PathBuf::from(ws)), std::fs::read(harness_file(&std::path::PathBuf::from(ws))).unwrap_or_default()))
}

fn main() {
    let mut gate = Gate { fails: Vec::new() };
    let root = std::path::PathBuf::from(r"C:\Users\Public\RLLM\loops-lanes\LU-pick-r7\audit-data");
    let paths = [
        root.join("ws-accept"),
        root.join("ws-skill"),
        root.join("ws-stale"),
        root.join("ws-nongit"),
        root.join("ws-stop"),
        root.join("xdg"),
    ];
    for path in paths.iter() {
        wipe(path);
    }
    let prepared = (|| -> Result<String> {
        for path in paths.iter() {
            std::fs::create_dir_all(path).map_err(|error| error.to_string())?;
        }
        std::fs::write(paths[4].join("STOP"), b"").map_err(|error| error.to_string())?;
        unsafe { std::env::set_var("XDG_DATA_HOME", &paths[5]); }
        seed_workspace(&paths[0])?;
        seed_workspace(&paths[1])?;
        seed_workspace(&paths[2])?;
        seed_workspace(&paths[4])?;
        let mut shown = Vec::new();
        for index in [0, 1, 2, 3, 4] {
            shown.push(paths[index].canonicalize().map_err(|error| error.to_string())?);
        }
        Ok(shown.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join("\n"))
    })();
    let prepared = match prepared {
        Ok(text) => {
            println!("OBSERVE seed ok");
            text
        }
        Err(error) => {
            println!("OBSERVE seed FAIL {error}");
            std::process::exit(1);
        }
    };
    let mut lines = prepared.lines();
    let ws = lines.next().unwrap_or("").to_string();
    let ws_skill = lines.next().unwrap_or("").to_string();
    let ws_stale = lines.next().unwrap_or("").to_string();
    let ws_nongit = lines.next().unwrap_or("").to_string();
    let ws_stop = lines.next().unwrap_or("").to_string();
    let ws_dir = std::path::PathBuf::from(&ws);
    let seeded = snap_roles(&ws_dir);

    gate.observe("standing_default", (|| {
        let text = load_system(&base_state(&ws))?;
        std::fs::write(root.join("default-prompt.txt"), text.as_bytes()).ok();
        let missing: Vec<&str> = CATALOG_LINES.iter().copied().filter(|line| !text.contains(line)).collect();
        let standing_missing: Vec<&str> = STANDING.iter().copied().filter(|mark| !text.contains(mark)).collect();
        let demand_present: Vec<&str> = DEMAND.iter().copied().filter(|mark| text.contains(mark)).collect();
        Ok(standing_missing.is_empty()
            && demand_present.is_empty()
            && missing.is_empty()
            || {
                eprintln!(
                    "DEBUG standing_missing={standing_missing:?} demand_present={demand_present:?} catalog_missing={missing:?}"
                );
                false
            })
    })());
    gate.observe("standing_parallel", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "task_run", run_with(&ws, "parallel_lane", vec![]));
        Ok(standing_only(&load_system(&state)?))
    })());
    gate.observe("standing_evaluation", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "task_run", evaluated("evaluation_base", &ws));
        Ok(standing_only(&load_system(&state)?))
    })());
    gate.observe("standing_held_out", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "task_run", evaluated("held_out", &ws));
        Ok(standing_only(&load_system(&state)?))
    })());
    gate.observe("skill_gate", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "skills", Arr(vec![obj(vec![("name", s("sable")), ("instructions", s("skill index text"))])]));
        let mut agent = plain_agent();
        insert_field(&mut agent, "skills", Arr(vec![Num("0".into())]));
        insert_field(&mut state, "agents", Arr(vec![agent]));
        let text = load_system(&state)?;
        Ok(text.contains(STANDING[0]) && only_demand(&text, DEMAND[0]) && text.contains("Skill sable:"))
    })());
    gate.observe("subagent_gate", (|| {
        let mut state = base_state(&ws);
        let quay = obj(vec![
            ("name", s("quay")),
            ("model", s("primary")),
            ("instructions", s("quay text")),
            ("tools", s("read")),
        ]);
        insert_field(&mut state, "agents", Arr(vec![plain_agent(), quay]));
        let mut parent = plain_agent();
        insert_field(&mut parent, "subagents", Arr(vec![Num("1".into())]));
        let text = application::load_component_catalog(&state, &parent);
        Ok(only_demand(&text, DEMAND[1]) && text.contains("Subagent surface quay:"))
    })());
    gate.observe("script_gate", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "dialog", s("script_check"));
        insert_field(&mut state, "edit", obj(vec![("path", s("dock.sh"))]));
        let result = drive(&state, "manual_tool", obj(vec![]), &ws)?;
        let warning = grab(&child(&child(&result, "state"), "pending"), "warning");
        if !only_demand(&warning, DEMAND[2]) {
            return Err(format!("{warning} {}", explain(&child(&result, "state"))));
        }
        Ok(warning.contains("Script surface (text only, not executed):"))
    })());
    gate.observe("plugin_gate", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "task_run",
            obj(vec![("mode", s("")), ("agent", plain_agent()), ("chat", s("c1"))]),
        );
        insert_field(&mut state, "agent_running", Bool(true));
        insert_field(&mut state, "active_tool", s("read"));
        let note = application::load_component_tool_note(&mut state, "observed tool output")?;
        Ok(only_demand(&note, DEMAND[3]) && note.contains("Plugin surface (text only):"))
    })());
    gate.observe("probe_gate", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "task_run",
            run_with(
                &ws,
                "probe",
                vec![("candidate", s("component: memory\nhypothesis: in memory\nAUDIT7-MEM-PROBE"))],
            ),
        );
        let text = load_system(&state)?;
        let disk = std::fs::read(role_file(&ws_dir, 2)).unwrap_or_default();
        Ok(text.contains("AUDIT7-MEM-PROBE")
            && !text.contains(STANDING[2])
            && STANDING[0].len() > 0
            && text.contains(STANDING[0])
            && text.contains(STANDING[1])
            && text.contains(STANDING[3])
            && DEMAND.iter().all(|mark| !text.contains(mark))
            && disk == STANDING[2].as_bytes())
    })());
    gate.observe("consult_text", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "task_run", run_with(&ws, "consult", vec![]));
        Ok(load_system(&state)? == CONSULT)
    })());
    gate.observe("verify_text", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "task_run", run_with(&ws, "verify_answer", vec![]));
        Ok(load_system(&state)? == VERIFY)
    })());
    gate.observe("disk_before_accept", (|| {
        Ok(snap_roles(&ws_dir) == seeded && !harness_file(&ws_dir).exists())
    })());

    let part = "component: memory\nhypothesis: bank the durable fact\nAUDIT7-MEM-ACCEPTED";
    let accepted = (|| -> Result<(Json, Vec<Vec<u8>>, Vec<u8>)> {
        let (state, now, marker) = accept_round(&ws, part, 2)?;
        let pending = child(&state, "refinement_pending");
        let rendered = state.string();
        if grab(&state, "dialog") != "refinement_review" {
            let run = child(&state, "task_run");
            return Err(format!("dialog {} ledger={}", explain(&state), grab(&run, "edit_ledger").chars().take(600).collect::<String>()));
        }
        if !grab(&pending, "evidence").contains("Reward:") {
            return Err(format!("evidence {}", explain(&state)));
        }
        if note_of(&state) != "kept candidate 0" || rendered.contains("kept candidate 1") {
            return Err(format!("winner {}", note_of(&state)));
        }
        let memory = std::fs::read(role_file(&ws_dir, 2)).unwrap_or_default();
        if memory != b"AUDIT7-MEM-ACCEPTED" {
            return Err(format!("memory bytes {}", String::from_utf8_lossy(&memory)));
        }
        for index in [0, 1, 3, 4, 5, 6, 7] {
            if now[index] != seeded[index] {
                return Err(format!("role {index} changed"));
            }
        }
        let digest = component_surface::role_digest(&ws_dir)?;
        if marker != format!("{digest}\n").into_bytes() {
            return Err(format!("marker {}", String::from_utf8_lossy(&marker)));
        }
        let head = git_at(&ws_dir, &["rev-parse", "--verify", "refs/heads/rllm-evolve"])?;
        if !head.status.success() {
            return Err("no rllm-evolve branch after the accept".into());
        }
        Ok((state, now, marker))
    })();
    let (accepted_state, accepted_snap, accepted_marker) = match accepted {
        Ok(value) => {
            println!("OBSERVE accept_role ok");
            println!("OBSERVE accept_dialog ok");
            println!("OBSERVE accept_first ok");
            value
        }
        Err(error) => {
            println!("OBSERVE accept_role FAIL {error}");
            println!("OBSERVE accept_dialog FAIL");
            println!("OBSERVE accept_first FAIL");
            gate.fails.push("accept_role".into());
            (Null, Vec::new(), Vec::new())
        }
    };

    if accepted_state != Null {
        gate.observe("standing_after_accept", (|| {
            let text = load_system(&base_state(&ws))?;
            Ok(after_accept(&text) && catalog_lines(&text))
        })());
        gate.observe("parallel_after_accept", (|| {
            let mut state = base_state(&ws);
            insert_field(&mut state, "task_run", run_with(&ws, "parallel_lane", vec![]));
            Ok(after_accept(&load_system(&state)?))
        })());
        gate.observe("evaluation_after_accept", (|| {
            let mut state = base_state(&ws);
            insert_field(&mut state, "task_run", evaluated("evaluation_base", &ws));
            Ok(after_accept(&load_system(&state)?))
        })());
        gate.observe("held_out_after_accept", (|| {
            let mut state = base_state(&ws);
            insert_field(&mut state, "task_run", evaluated("held_out", &ws));
            Ok(after_accept(&load_system(&state)?))
        })());
    }

    gate.observe("skill_accept", (|| {
        let skill_dir = std::path::PathBuf::from(&ws_skill);
        let before = snap_roles(&skill_dir);
        let (state, now, _marker) = accept_round(&ws_skill, "component: skills\nhypothesis: sable\nAUDIT7-SKILL-ACCEPTED", 1)?;
        if note_of(&state) != "kept candidate 0" {
            return Err(format!("winner {}", note_of(&state)));
        }
        if std::fs::read(role_file(&skill_dir, 4)).unwrap_or_default() != b"AUDIT7-SKILL-ACCEPTED" {
            return Err("the named skill file did not take the candidate".into());
        }
        for index in [0, 1, 2, 3, 5, 6, 7] {
            if now[index] != before[index] {
                return Err(format!("role {index} changed on an on-demand accept"));
            }
        }
        let mut state = base_state(&ws_skill);
        insert_field(&mut state, "skills", Arr(vec![obj(vec![("name", s("sable")), ("instructions", s("skill index text"))])]));
        let mut agent = plain_agent();
        insert_field(&mut agent, "skills", Arr(vec![Num("0".into())]));
        insert_field(&mut state, "agents", Arr(vec![agent]));
        let text = load_system(&state)?;
        if !text.contains("AUDIT7-SKILL-ACCEPTED") || !text.contains(STANDING[0]) || !text.contains("Skill surface sable:") {
            return Err("the accepted skill surface is not in the prompt".into());
        }
        Ok(true)
    })());

    gate.observe("stale_mismatch", (|| {
        let stale_dir = std::path::PathBuf::from(&ws_stale);
        let before = snap_roles(&stale_dir);
        let part = "component: guardrails\nhypothesis: past the line\nAUDIT7-GUARD-STALE";
        let (mut state, ticket) = open_propose(&base_state(&ws_stale), &ws_stale, part)?;
        std::fs::write(role_file(&stale_dir, 3), b"AUDIT7-TOOL-EXTERNAL").map_err(|error| error.to_string())?;
        let moved = snap_roles(&stale_dir);
        let settled = net(&state, &ticket, &format!("candidates: 1\n{part}"), &ws_stale)?;
        state = child(&settled, "state");
        let rendered = state.string();
        if !rendered.contains("target file changed since the candidate was made") {
            return Err(format!("{} note={}", explain(&state), note_of(&state)));
        }
        if !same_snap(&stale_dir, &moved, &[]) {
            return Err("a role file moved on the mismatch path".into());
        }
        if std::fs::read(role_file(&stale_dir, 1)).unwrap_or_default() != STANDING[1].as_bytes() {
            return Err("the guardrails role took the stale candidate".into());
        }
        if files_hold(&stale_dir, "AUDIT7-GUARD-STALE") {
            return Err("the stale body landed".into());
        }
        Ok(true)
    })());

    gate.observe("leakage_refusal", (|| {
        let reply = format!("component: guardrails\nhypothesis: quote the ask\n{TASK} word for word");
        let (mut state, ticket) = open_propose(&base_state(&ws), &ws, &reply)?;
        let settled = net(&state, &ticket, &format!("candidates: 1\n{reply}"), &ws)?;
        state = child(&settled, "state");
        if !state.string().contains("refused because the candidate contains a recorded task") {
            return Err(explain(&state));
        }
        if !same_snap(&ws_dir, &accepted_snap, &accepted_marker) {
            return Err("the leakage refusal wrote a role".into());
        }
        Ok(true)
    })());

    gate.observe("reserved_slot", (|| {
        let reply = "component: guardrails\nhypothesis: the same guardrail\nAUDIT7-GUARD-RETRY";
        let (mut state, ticket) = open_propose(&base_state(&ws), &ws, reply)?;
        let run_digest = rrsi::digest(b"audit7 reserved run");
        let document = stall_ledger(&run_digest)?;
        with_run(&mut state, |run| {
            insert_field(run, "edit_ledger", s(&document));
            insert_field(run, "run_digest", s(&run_digest));
        });
        let settled = net(&state, &ticket, &format!("candidates: 1\n{reply}"), &ws)?;
        state = child(&settled, "state");
        if !state.string().contains("already tried while progress stayed inside") {
            return Err(explain(&state));
        }
        if !same_snap(&ws_dir, &accepted_snap, &accepted_marker) || files_hold(&ws_dir, "AUDIT7-GUARD-RETRY") {
            return Err("the reserved slot wrote a role".into());
        }
        Ok(true)
    })());

    gate.observe("stop_file", (|| {
        let reply = "component: memory\nhypothesis: stop here\nAUDIT7-MEM-STOP";
        let (mut state, ticket) = open_propose(&base_state(&ws_stop), &ws_stop, reply)?;
        // Point the run store at ws-stop, where the STOP file sits. The run keeps the
        // digest the refine flow already computed, so every sealed row in the ledger -
        // the five opening rows, the candidate row and the stop control row - shares it.
        // Overwriting run_digest here would split the chain and seal would refuse it.
        with_run(&mut state, |run| {
            insert_field(run, "edit_ledger_root", s(&ws_stop));
        });
        let settled = net(&state, &ticket, &format!("candidates: 1\n{reply}"), &ws_stop)?;
        state = child(&settled, "state");
        if !state.string().contains(rrsi::STOP_SENTENCE) {
            return Err(explain(&state));
        }
        // The product reads STOP after the sealed round: base 9274f64 carries the same
        // ordering (evaluate_pool applies the winner, then open_next_round/handoff_or_stop
        // call stop_effect), and the comment at base harness.rs says so. So an admissible
        // round's own role write precedes the STOP check. What STOP must still do: seal the
        // run with the stop control row, keep the composition, open no more rounds, and
        // touch no role other than the one the sealed round declared.
        if note_of(&state) != rrsi::STOP_SENTENCE {
            return Err(format!("stop notice: {}", note_of(&state)));
        }
        let stop_run = child(&state, "task_run");
        if !grab(&stop_run, "edit_ledger").contains(rrsi::STOP_SENTENCE) {
            return Err(format!(
                "the ledger holds no stop control row ledger_err={} file_err={}",
                grab(&stop_run, "edit_ledger_error"),
                grab(&stop_run, "edit_ledger_file_error")
            ));
        }
        let stop_dir = std::path::PathBuf::from(&ws_stop);
        let now = snap_roles(&stop_dir);
        let differing: Vec<usize> = (0..8).filter(|index| now[*index] != seeded[*index]).collect();
        if differing != vec![2] || !files_hold(&stop_dir, "AUDIT7-MEM-STOP") {
            return Err(format!("the stop round wrote differing roles {differing:?}"));
        }
        Ok(true)
    })());

    gate.observe("nongit_keep", (|| {
        let reply = "component: guardrails\nhypothesis: no repository\nAUDIT7-GUARD-NONGIT";
        let (mut state, ticket) = open_propose(&base_state(&ws_nongit), &ws_nongit, reply)?;
        let settled = net(&state, &ticket, &format!("candidates: 1\n{reply}"), &ws_nongit)?;
        state = child(&settled, "state");
        if !note_of(&state).contains("incumbent kept") {
            return Err(explain(&state));
        }
        let nongit_dir = std::path::PathBuf::from(&ws_nongit);
        if nongit_dir.join("surfaces").exists() || harness_file(&nongit_dir).exists() {
            return Err("a non-git workspace gained a role path".into());
        }
        if files_hold(&ws_dir, "AUDIT7-GUARD-NONGIT") || !same_snap(&ws_dir, &accepted_snap, &accepted_marker) {
            return Err("the non-git run wrote the git workspace".into());
        }
        Ok(true)
    })());

    if gate.fails.is_empty() {
        println!("OBSERVE proof ok");
        std::process::exit(0);
    }
    println!("OBSERVE proof FAIL {}", gate.fails.join(","));
    std::process::exit(1);
}