include!("lib.rs");

const TASK: &str = "fold the west span";
const TOOLS: &str = "service,delegate,list,read,search,write,acquire,netobserve,device,listing,regions,packets,inspect,compare,observations,hypotheses,experiments,reconstruct,capture,web_read,web_search,mcp,script_check,script_run,phone_list,phone_read,phone_stat,phone_search,phone_create,phone_create_file,phone_write,phone_update,phone_mkdir,phone_create_folder,phone_rename,phone_move,phone_copy,drive_list,drive_read,drive_create,drive_update,drive_folder,device_shell_connect,device_shell_pair,device_shell_status,device_shell_command,device_shell_list,device_shell_stat,device_shell_read,device_shell_write,device_shell_install,device_shell_close,self_build,rea";
const STANDING: [&str; 4] = [
    "R7MARK-PROMPT-STANDING",
    "R7MARK-GUARD-STANDING",
    "R7MARK-MEMORY-STANDING",
    "R7MARK-TGUIDE-STANDING",
];
const DEMAND: [&str; 4] = [
    "R7MARK-SKILL-ONDEMAND",
    "R7MARK-SUBAGENT-ONDEMAND",
    "R7MARK-SCRIPT-ONDEMAND",
    "R7MARK-PLUGIN-ONDEMAND",
];
const PART: &str = "component: guardrails\nhypothesis: hold the line\nR7MARK-GUARD-ACCEPTED";
const STALE: &str = "component: guardrails\nhypothesis: past the line\nR7MARK-GUARD-STALE";
const ROLES: [&str; 8] = [
    "surfaces/system-prompt.txt",
    "surfaces/guardrails.txt",
    "surfaces/memory.txt",
    "surfaces/tool-guidance.txt",
    "surfaces/skills/ridge.txt",
    "surfaces/subagents/keel.txt",
    "surfaces/scripts/latch.txt",
    "surfaces/plugins/read.txt",
];
const BODIES: [&str; 8] = [
    "R7MARK-PROMPT-STANDING",
    "R7MARK-GUARD-STANDING",
    "R7MARK-MEMORY-STANDING",
    "R7MARK-TGUIDE-STANDING",
    "R7MARK-SKILL-ONDEMAND",
    "R7MARK-SUBAGENT-ONDEMAND",
    "R7MARK-SCRIPT-ONDEMAND",
    "R7MARK-PLUGIN-ONDEMAND",
];
const CONSULT: &str = "Answer the task in plain text. No JSON and no tools.";
const VERIFY: &str = "You check another model's answer for the treating physician. The first line is AGREE or DISAGREE. Then plain sentences naming what you would change. No JSON, no tools, and no disclaimer that you are an AI.";
const CATALOG_LINES: [&str; 11] = [
    "Available operations for this agent:",
    "read(path).",
    "script_check(path).",
    "script_run(path).",
    "self_build(path,content",
    "inspect(path) observes",
    "list(path).",
    "write(path,content).",
    "search(path,query).",
    "compare(path,other) compares",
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
        ("name", s("proof-agent")),
        ("model", s("primary")),
        ("instructions", s("incumbent instructions stay")),
        ("tools", s(TOOLS)),
    ])
}

fn base_state(ws: &str) -> Json {
    let profile = obj(vec![
        ("name", s("proof")),
        ("protocol", s("local")),
        ("model", s("proof-model")),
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

fn standing_clean(text: &str) -> bool {
    STANDING.iter().all(|mark| text.contains(mark)) && DEMAND.iter().all(|mark| !text.contains(mark))
}

fn accepted_clean(text: &str) -> bool {
    text.contains("R7MARK-GUARD-ACCEPTED")
        && text.contains(STANDING[0])
        && text.contains(STANDING[2])
        && text.contains(STANDING[3])
        && !text.contains(STANDING[1])
        && DEMAND.iter().all(|mark| !text.contains(mark))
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
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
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
        "notice={} dialog={} phase={} round_note={} run_ledger_error={} pending_ledger_error={}",
        grab(state, "notice"),
        grab(state, "dialog"),
        phase_of(state),
        note_of(state),
        grab(&run, "edit_ledger_error"),
        grab(&pending, "edit_ledger_error")
    )
}

fn sha_checks(bytes: &[u8]) -> Json {
    obj(vec![
        ("method", s("sha256")),
        ("expected", s(&rrsi::digest(bytes))),
    ])
}

fn pool_text(part: &str, count: usize) -> String {
    let mut parts = Vec::new();
    for _ in 0..count {
        parts.push(part);
    }
    format!("candidates: {count}\n{}", parts.join("\n---\n"))
}

fn seed_messages() -> Vec<Json> {
    vec![obj(vec![("role", s("system")), ("content", s("seed system"))])]
}

fn load_system(state: &Json) -> Result<String> {
    let messages = application::load_component_messages(state, seed_messages())?;
    Ok(system_of(&messages))
}

fn role_file(ws: &std::path::Path, index: usize) -> std::path::PathBuf {
    ws.join(ROLES[index])
}

fn snap_roles(ws: &std::path::Path) -> Vec<Vec<u8>> {
    (0..8)
        .map(|index| std::fs::read(role_file(ws, index)).unwrap_or_default())
        .collect()
}

fn harness_file(ws: &std::path::Path) -> std::path::PathBuf {
    ws.join("rllm-harness.txt")
}

fn files_hold(ws: &std::path::Path, needle: &str) -> bool {
    if std::fs::read(harness_file(ws))
        .unwrap_or_default()
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
    {
        return true;
    }
    (0..8).any(|index| {
        std::fs::read(role_file(ws, index))
            .unwrap_or_default()
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    })
}

fn same_snap(ws: &std::path::Path, snap: &[Vec<u8>], harness: &[u8]) -> bool {
    snap_roles(ws) == snap && std::fs::read(harness_file(ws)).unwrap_or_default() == harness
}

fn git_at(dir: &std::path::Path, args: &[&str]) -> Result<std::process::Output> {
    std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "RLLM")
        .env("GIT_AUTHOR_EMAIL", "rllm@localhost")
        .env("GIT_COMMITTER_NAME", "RLLM")
        .env("GIT_COMMITTER_EMAIL", "rllm@localhost")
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
    let _ = std::process::Command::new("cmd")
        .args(["/C", "rmdir", "/S", "/Q"])
        .arg(path)
        .status();
}

fn seed_workspace(ws: &std::path::Path) -> Result<()> {
    for (index, body) in BODIES.iter().enumerate() {
        let path = role_file(ws, index);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(&path, body.as_bytes()).map_err(|error| error.to_string())?;
    }
    std::fs::write(ws.join("latch.sh"), b"").map_err(|error| error.to_string())?;
    git_ok(ws, &["init"])?;
    git_ok(ws, &["config", "core.autocrlf", "false"])?;
    git_ok(ws, &["config", "commit.gpgsign", "false"])?;
    let mut add = vec!["add", "--"];
    add.extend_from_slice(&ROLES);
    add.push("latch.sh");
    git_ok(ws, &add)?;
    git_ok(
        ws,
        &[
            "-c",
            "user.name=RLLM",
            "-c",
            "user.email=rllm@localhost",
            "commit",
            "-m",
            "seed",
        ],
    )?;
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

fn open_propose(base: &Json, ws: &str) -> Result<(Json, String)> {
    let opened = drive(
        base,
        "refine",
        obj(vec![("task", s(TASK)), ("response_checks", s("seed phrase"))]),
        ws,
    )?;
    let mut state = child(&opened, "state");
    let ticket = grab(&child(&opened, "effect"), "model_ticket");
    if ticket.is_empty() {
        return Err(format!("refine produced no ticket {}", explain(&state)));
    }
    let based = net(&state, &ticket, "baseline held", ws)?;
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

fn main() {
    let mut gate = Gate { fails: Vec::new() };
    let root = std::path::PathBuf::from(r"C:\Users\Public\RLLM\loops-lanes\LU-pick-r7\target");
    let ws_path = root.join("proof-ws");
    let nongit_path = root.join("proof-nongit");
    let stop_path = root.join("proof-stop");
    let xdg_path = root.join("proof-xdg");
    wipe(&ws_path);
    wipe(&nongit_path);
    wipe(&stop_path);
    wipe(&xdg_path);
    let prepared = (|| -> Result<String> {
        std::fs::create_dir_all(&ws_path).map_err(|error| error.to_string())?;
        std::fs::create_dir_all(&nongit_path).map_err(|error| error.to_string())?;
        std::fs::create_dir_all(&stop_path).map_err(|error| error.to_string())?;
        std::fs::create_dir_all(&xdg_path).map_err(|error| error.to_string())?;
        std::fs::write(stop_path.join("STOP"), b"").map_err(|error| error.to_string())?;
        unsafe {
            std::env::set_var("XDG_DATA_HOME", &xdg_path);
        }
        seed_workspace(&ws_path)?;
        let canonical = ws_path.canonicalize().map_err(|error| error.to_string())?;
        let nongit = nongit_path.canonicalize().map_err(|error| error.to_string())?;
        let stop = stop_path.canonicalize().map_err(|error| error.to_string())?;
        Ok(format!(
            "{}\n{}\n{}",
            canonical.display(),
            nongit.display(),
            stop.display()
        ))
    })();
    let (ws, nongit, stop) = match prepared {
        Ok(text) => {
            println!("OBSERVE seed ok");
            let mut lines = text.lines();
            (
                lines.next().unwrap_or("").to_string(),
                lines.next().unwrap_or("").to_string(),
                lines.next().unwrap_or("").to_string(),
            )
        }
        Err(error) => {
            println!("OBSERVE seed FAIL {error}");
            std::process::exit(1);
        }
    };
    let ws_dir = std::path::PathBuf::from(&ws);
    let seeded = snap_roles(&ws_dir);

    gate.observe("messages_default", (|| {
        let text = load_system(&base_state(&ws))?;
        Ok(standing_clean(&text) && catalog_lines(&text))
    })());
    gate.observe("messages_parallel", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "task_run", run_with(&ws, "parallel_lane", vec![]));
        Ok(standing_clean(&load_system(&state)?))
    })());
    gate.observe("messages_evaluation", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "task_run",
            run_with(
                &ws,
                "evaluation_base",
                vec![("evaluation", obj(vec![("task", s("separate east span"))]))],
            ),
        );
        Ok(standing_clean(&load_system(&state)?))
    })());
    gate.observe("messages_held_out", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "task_run",
            run_with(
                &ws,
                "held_out",
                vec![("evaluation", obj(vec![("task", s("separate east span"))]))],
            ),
        );
        Ok(standing_clean(&load_system(&state)?))
    })());
    gate.observe("skill_surface", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "skills",
            Arr(vec![obj(vec![("name", s("ridge")), ("instructions", s("stay"))])]),
        );
        let mut agent = plain_agent();
        insert_field(&mut agent, "skills", Arr(vec![Num("0".into())]));
        insert_field(&mut state, "agents", Arr(vec![agent]));
        let text = load_system(&state)?;
        Ok(text.contains(STANDING[0]) && only_demand(&text, DEMAND[0]))
    })());
    gate.observe("catalog_subagent", (|| {
        let mut state = base_state(&ws);
        let keel = obj(vec![
            ("name", s("keel")),
            ("model", s("primary")),
            ("instructions", s("keel stays")),
            ("tools", s("read")),
        ]);
        insert_field(&mut state, "agents", Arr(vec![plain_agent(), keel]));
        let mut parent = plain_agent();
        insert_field(&mut parent, "subagents", Arr(vec![Num("1".into())]));
        let text = application::load_component_catalog(&state, &parent);
        Ok(only_demand(&text, DEMAND[1]))
    })());
    gate.observe("script_surface", (|| {
        let mut state = base_state(&ws);
        insert_field(&mut state, "dialog", s("script_check"));
        insert_field(&mut state, "edit", obj(vec![("path", s("latch.sh"))]));
        let result = drive(&state, "manual_tool", obj(vec![]), &ws)?;
        let warning = grab(&child(&child(&result, "state"), "pending"), "warning");
        if !only_demand(&warning, DEMAND[2]) {
            return Err(format!("{warning} {}", explain(&child(&result, "state"))));
        }
        Ok(warning.contains("Script surface (text only, not executed):"))
    })());
    gate.observe("plugin_surface", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "task_run",
            obj(vec![
                ("mode", s("")),
                ("agent", plain_agent()),
                ("chat", s("c1")),
            ]),
        );
        insert_field(&mut state, "agent_running", Bool(true));
        insert_field(&mut state, "active_tool", s("read"));
        let note = application::load_component_tool_note(&mut state, "tool output held")?;
        Ok(only_demand(&note, DEMAND[3]) && note.contains("Plugin surface (text only):"))
    })());
    gate.observe("probe_surface", (|| {
        let mut state = base_state(&ws);
        insert_field(
            &mut state,
            "task_run",
            run_with(
                &ws,
                "probe",
                vec![(
                    "candidate",
                    s("component: guardrails\nhypothesis: hold\nR7MARK-GUARD-PROBE"),
                )],
            ),
        );
        let text = load_system(&state)?;
        let disk = std::fs::read(role_file(&ws_dir, 1)).unwrap_or_default();
        Ok(text.contains("R7MARK-GUARD-PROBE")
            && !text.contains(STANDING[1])
            && text.contains(STANDING[0])
            && text.contains(STANDING[2])
            && text.contains(STANDING[3])
            && DEMAND.iter().all(|mark| !text.contains(mark))
            && disk == STANDING[1].as_bytes())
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

    let accepted = (|| -> Result<(Json, Vec<Vec<u8>>, Vec<u8>)> {
        let opened = drive(
            &base_state(&ws),
            "refine",
            obj(vec![("task", s(TASK)), ("response_checks", s("seed phrase"))]),
            &ws,
        )?;
        let mut state = child(&opened, "state");
        let ticket = grab(&child(&opened, "effect"), "model_ticket");
        if ticket.is_empty() {
            return Err(format!("refine produced no ticket {}", explain(&state)));
        }
        with_run(&mut state, |run| {
            insert_field(run, "response_checks", sha_checks(PART.as_bytes()));
        });
        let based = net(&state, &ticket, "baseline held", &ws)?;
        state = child(&based, "state");
        let ticket = grab(&child(&based, "effect"), "model_ticket");
        if phase_of(&state) != "propose" || ticket.is_empty() {
            return Err(format!("baseline did not reach propose {}", explain(&state)));
        }
        let pooled = net(&state, &ticket, &pool_text(PART, 2), &ws)?;
        state = child(&pooled, "state");
        let pending = child(&state, "refinement_pending");
        let rendered = state.string();
        if grab(&state, "dialog") != "refinement_review" {
            let run = child(&state, "task_run");
            return Err(format!(
                "dialog {} ledger={}",
                explain(&state),
                grab(&run, "edit_ledger").chars().take(800).collect::<String>()
            ));
        }
        if !grab(&pending, "evidence").contains("Reward:") {
            return Err(format!("evidence {}", explain(&state)));
        }
        if grab(&pending, "round_note") != "kept candidate 0" || rendered.contains("kept candidate 1") {
            return Err(format!("winner {}", explain(&state)));
        }
        let guard = std::fs::read(role_file(&ws_dir, 1)).unwrap_or_default();
        if guard != b"R7MARK-GUARD-ACCEPTED" {
            return Err(format!("guardrails bytes {}", String::from_utf8_lossy(&guard)));
        }
        let now = snap_roles(&ws_dir);
        for index in [0, 2, 3, 4, 5, 6, 7] {
            if now[index] != seeded[index] {
                return Err(format!("role {index} changed"));
            }
        }
        let digest = component_surface::role_digest(&ws_dir)?;
        let marker = std::fs::read(harness_file(&ws_dir)).unwrap_or_default();
        if marker != format!("{digest}\n").into_bytes() {
            return Err(format!("marker {}", String::from_utf8_lossy(&marker)));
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
        gate.observe("messages_after_accept", (|| {
            let text = load_system(&base_state(&ws))?;
            Ok(accepted_clean(&text) && catalog_lines(&text))
        })());
        gate.observe("parallel_after_accept", (|| {
            let mut state = base_state(&ws);
            insert_field(&mut state, "task_run", run_with(&ws, "parallel_lane", vec![]));
            Ok(accepted_clean(&load_system(&state)?))
        })());
        gate.observe("evaluation_after_accept", (|| {
            let mut state = base_state(&ws);
            insert_field(
                &mut state,
                "task_run",
                run_with(
                    &ws,
                    "evaluation_base",
                    vec![("evaluation", obj(vec![("task", s("separate east span"))]))],
                ),
            );
            Ok(accepted_clean(&load_system(&state)?))
        })());
        gate.observe("held_out_after_accept", (|| {
            let mut state = base_state(&ws);
            insert_field(
                &mut state,
                "task_run",
                run_with(
                    &ws,
                    "held_out",
                    vec![("evaluation", obj(vec![("task", s("separate east span"))]))],
                ),
            );
            Ok(accepted_clean(&load_system(&state)?))
        })());
        gate.observe("stale_mismatch", (|| {
            let mut state = accepted_state.clone();
            let mut run = child(&state, "refinement_pending");
            if run == Null {
                return Err("no pending run".into());
            }
            insert_field(&mut state, "refinement_pending", Null);
            insert_field(&mut run, "phase", s("propose"));
            insert_field(&mut run, "mode", s("refine"));
            insert_field(&mut run, "response_checks", sha_checks(STALE.as_bytes()));
            insert_field(&mut state, "task_run", run);
            insert_field(&mut state, "dialog", Null);
            insert_field(&mut state, "busy", Bool(false));
            insert_field(&mut state, "model_expected", Null);
            let effect = application::resume_model(&mut state)?;
            let ticket = grab(&effect, "model_ticket");
            if ticket.is_empty() {
                return Err(format!("stale resume produced no ticket {}", explain(&state)));
            }
            let result = net(&state, &ticket, &pool_text(STALE, 1), &ws)?;
            let state = child(&result, "state");
            let rendered = state.string();
            if !rendered.contains("target file changed since the candidate was made") {
                let pending = child(&state, "refinement_pending");
                let guard = String::from_utf8_lossy(&std::fs::read(role_file(&ws_dir, 1)).unwrap_or_default()).to_string();
                let ledger = grab(&pending, "edit_ledger");
                let mut decisions = Vec::new();
                let mut rest = ledger.as_str();
                while let Some(at) = rest.find("\"decision\":\"") {
                    let tail = &rest[at + 12..];
                    let end = tail.find('"').unwrap_or(tail.len());
                    decisions.push(tail[..end].to_string());
                    rest = &tail[end..];
                }
                return Err(format!(
                    "{} source={} guard={guard} decisions={decisions:?}",
                    explain(&state),
                    grab(&pending, "source_digest")
                ));
            }
            if !same_snap(&ws_dir, &accepted_snap, &accepted_marker) {
                return Err("role bytes changed on mismatch".into());
            }
            if files_hold(&ws_dir, "R7MARK-GUARD-STALE") {
                return Err("stale body landed".into());
            }
            Ok(true)
        })());
    }

    gate.observe("leakage_refusal", (|| {
        let (mut state, ticket) = open_propose(&base_state(&ws), &ws)?;
        let reply = format!("component: memory\nhypothesis: hold\n{TASK} extra");
        let result = net(&state, &ticket, &reply, &ws)?;
        state = child(&result, "state");
        if !state.string().contains("refused because the candidate contains a recorded task") {
            return Err(explain(&state));
        }
        if !same_snap(&ws_dir, &accepted_snap, &accepted_marker) {
            return Err("leakage wrote a role".into());
        }
        Ok(true)
    })());
    gate.observe("reserved_slot", (|| {
        let (mut state, ticket) = open_propose(&base_state(&ws), &ws)?;
        let run_digest = rrsi::digest(b"r7 reserved run");
        let document = stall_ledger(&run_digest)?;
        with_run(&mut state, |run| {
            insert_field(run, "edit_ledger", s(&document));
            insert_field(run, "run_digest", s(&run_digest));
        });
        let reply = "component: guardrails\nhypothesis: again\nR7MARK-GUARD-STALLTRY";
        let result = net(&state, &ticket, reply, &ws)?;
        state = child(&result, "state");
        if !state.string().contains("already tried while progress stayed inside") {
            return Err(explain(&state));
        }
        if !same_snap(&ws_dir, &accepted_snap, &accepted_marker) || files_hold(&ws_dir, "R7MARK-GUARD-STALLTRY") {
            return Err("reserved slot wrote a role".into());
        }
        Ok(true)
    })());
    gate.observe("stop_file", (|| {
        let (mut state, ticket) = open_propose(&base_state(&ws), &ws)?;
        let run_digest = rrsi::digest(b"r7 stop run");
        with_run(&mut state, |run| {
            insert_field(run, "edit_ledger_root", s(&stop));
            insert_field(run, "run_digest", s(&run_digest));
        });
        let reply = format!("component: memory\nhypothesis: hold\n{TASK} stop");
        let result = net(&state, &ticket, &reply, &ws)?;
        state = child(&result, "state");
        if !state.string().contains(rrsi::STOP_SENTENCE) {
            return Err(explain(&state));
        }
        if !same_snap(&ws_dir, &accepted_snap, &accepted_marker) {
            return Err("STOP wrote a role".into());
        }
        Ok(true)
    })());
    gate.observe("nongit_keep", (|| {
        let (mut state, ticket) = open_propose(&base_state(&nongit), &nongit)?;
        let reply = "component: guardrails\nhypothesis: hold the line\nR7MARK-GUARD-NONGIT";
        let result = net(&state, &ticket, &pool_text(reply, 1), &nongit)?;
        state = child(&result, "state");
        if !note_of(&state).contains("incumbent kept") {
            return Err(explain(&state));
        }
        let nongit_dir = std::path::PathBuf::from(&nongit);
        if nongit_dir.join("surfaces").exists() || nongit_dir.join("rllm-harness.txt").exists() {
            return Err("non-git workspace gained a role path".into());
        }
        if files_hold(&ws_dir, "R7MARK-GUARD-NONGIT") || !same_snap(&ws_dir, &accepted_snap, &accepted_marker) {
            return Err("non-git run wrote the git workspace".into());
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
