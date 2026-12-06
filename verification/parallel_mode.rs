//! Parallel-agent mode on an agent profile: the profile's own model and a
//! second model answer one question at the same time. Agreeing drafts merge.
//! A material difference is researched on the web and the primary names the
//! pick. A second model that is down still delivers a reply, marked unverified.
//! A profile without the mode behaves exactly as before.
//!
//! The product is the shipped desktop executable driven through its own JSON
//! operation envelope. The provider, search and page peers are a loopback HTTP
//! server this twin starts; the twin carries the product's own request bytes to
//! that peer and returns the peer's real response bytes to the product, which
//! parses them with its own parsers.
mod twin;
use twin::{b, n, obj, s, Controller, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const SCOPE: &str = "Executed output/desktop/RLLM-Desktop.exe --jsonl: agent profile with parallel mode, two provider requests issued in one turn, agreement merge, disagreement web research and adjudication, second model unreachable, and a profile without the mode. The provider, search and page peers are a loopback HTTP server this twin started; the product's own request bytes were carried to it and its real response bytes were returned to the product, which parsed them with its own parsers. A real provider, a real web index and a real browser are not claimed.";

const QUESTION: &str = "Which city is the capital of France?";
const PRIMARY_DRAFT: &str = "The capital of France is Paris.";
const SECOND_DRAFT: &str = "The capital of France is Lyon.";

/// Draft pairs and the decision the product must reach about them. A pair that
/// differs in what it claims must send the turn to web research; a pair that
/// claims the same thing must merge without research.
const AGREEMENT_CASES: &[(&str, &str, &str, bool)] = &[
    ("the same sentence", "The capital of France is Paris.", "The capital of France is Paris.", false),
    ("the same claim in another order", "Paris is the capital of France.", "The capital of France is Paris.", false),
    ("a plural and its singular", "The mitochondria is the powerhouse of the cell.", "Mitochondria are the powerhouses of the cell.", false),
    ("an answer with more detail", "It costs 5 dollars.", "It costs 5 dollars and 10 cents.", false),
    ("two short acknowledgements", "Ok.", "Sure.", false),
    ("a different city", "The capital of France is Paris.", "The capital of France is Lyon.", true),
    ("a different number", "The answer is 42.", "The answer is 43.", true),
    ("a different measurement", "The boiling point of water is 100 C.", "The boiling point of water is 50 C.", true),
    ("opposite answers", "Yes.", "No.", true),
    ("a negation", "The dose is 5 mg.", "The dose is not 5 mg.", true),
    ("a different answer", "Use asyncio.run() as the entry point.", "Call the event loop manually with uvloop.", true),
];

#[derive(Clone)]
struct Routes {
    primary_draft: String,
    second_draft: String,
    merge_reply: String,
    /// The second connection refuses every request, the way a down model does.
    second_down: bool,
}

#[derive(Clone)]
struct Seen {
    path: String,
    body: String,
    at_micros: u128,
    sent_micros: u128,
    merge: bool,
}

struct Peer {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    routes: Arc<Mutex<Routes>>,
}

impl Peer {
    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("peer log").clone()
    }
    fn since(&self, mark: usize) -> Vec<Seen> {
        self.requests().into_iter().skip(mark).collect()
    }
    fn second_down(&self) -> bool {
        self.routes.lock().expect("routes").second_down
    }
}

fn spawn_peer(routes: Arc<Mutex<Routes>>) -> Peer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the loopback peer");
    let port = listener.local_addr().expect("peer address").port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let table = Arc::clone(&routes);
    let clock = Instant::now();
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else { continue };
            let log = Arc::clone(&log);
            let table = Arc::clone(&table);
            let clock = clock;
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => {
                            head.push(byte[0]);
                            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" { break; }
                        }
                        Err(_) => break,
                    }
                }
                let request = String::from_utf8_lossy(&head).to_string();
                let length = content_length(&request);
                let mut body = vec![0u8; length];
                if length > 0 && stream.read_exact(&mut body).is_err() { return; }
                let body = String::from_utf8_lossy(&body).to_string();
                let line = request.lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let at_micros = clock.elapsed().as_micros() as u128;
                let merge = body.contains("PRIMARY DRAFT:");
                log.lock().expect("peer log").push(Seen { path: path.clone(), body: body.clone(), at_micros, sent_micros: at_micros, merge });
                let reply = answer(&path, &body, &table, port);
                // A draft on the primary lane answers slowly, so a second request that
                // arrives before this response was written can only have been in flight
                // at the same time as the first.
                if path.starts_with("/primary") && !merge { std::thread::sleep(std::time::Duration::from_millis(400)); }
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
                let sent_micros = clock.elapsed().as_micros() as u128;
                if let Some(entry) = log.lock().expect("peer log").iter_mut().rev().find(|entry| entry.path == path && entry.sent_micros == entry.at_micros) {
                    entry.sent_micros = sent_micros;
                }
            });
        }
    });
    Peer { port, seen, routes: Arc::clone(&routes) }
}

fn content_length(request: &str) -> usize {
    for line in request.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.trim().eq_ignore_ascii_case("content-length") {
            return value.trim().parse().unwrap_or(0);
        }
    }
    0
}

fn answer(path: &str, body: &str, routes: &Arc<Mutex<Routes>>, port: u16) -> String {
    let routes = routes.lock().expect("routes");
    if body.contains("PRIMARY DRAFT:") {
        return http_response("application/json", &completion(&routes.merge_reply));
    }
    if path.starts_with("/primary") {
        return http_response("application/json", &completion(&routes.primary_draft));
    }
    if path.starts_with("/second") {
        return http_response("application/json", &completion(&routes.second_draft));
    }
    if path.starts_with("/search") {
        let query = decode(&query_of(path));
        let body = format!(
            "{{\"query\":{},\"number_of_results\":1,\"results\":[{{\"url\":\"http://127.0.0.1:{port}/page\",\"title\":\"Capital of France\",\"content\":\"Paris is the capital and most populous city of France.\",\"engine\":\"loopback\"}}]}}",
            json_string(&query)
        );
        return http_response("application/json", &body);
    }
    if path.starts_with("/page") {
        return http_response("text/html", "<html><body><h1>Paris</h1><p>Paris is the capital and most populous city of France.</p></body></html>");
    }
    http_response("application/json", "{}")
}

fn query_of(path: &str) -> String {
    let Some((_, query)) = path.split_once('?') else { return String::new() };
    query.split('&').find_map(|pair| pair.strip_prefix("q=")).unwrap_or("").to_string()
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        if bytes[index] == b'+' { out.push(b' '); index += 1; continue; }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn completion(content: &str) -> String {
    format!("{{\"choices\":[{{\"message\":{{\"content\":{}}},\"finish_reason\":\"stop\"}}]}}", json_string(content))
}

fn http_response(content_type: &str, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn fetch(effect: &Value) -> Result<Vec<u8>, String> {
    let host = text(effect, "host");
    let port: u16 = match effect.get("port") {
        Some(Value::Num(value)) => value.parse().unwrap_or(80),
        Some(Value::Str(value)) => value.parse().unwrap_or(80),
        _ => 80,
    };
    let wire = text(effect, "wire");
    let mut stream = std::net::TcpStream::connect((host.as_str(), port)).map_err(|error| error.to_string())?;
    stream.write_all(wire.as_bytes()).map_err(|error| error.to_string())?;
    let mut out = Vec::new();
    stream.read_to_end(&mut out).map_err(|error| error.to_string())?;
    Ok(out)
}

/// The desktop runs the requests of one effect in waves: requests are grouped
/// by their connection lane, a lane may run up to its own stream limit at once,
/// and every request of a wave runs on its own thread. This twin performs the
/// same wave so the product's own request bytes reach the peer together.
fn fetch_pair(effects: &[Value]) -> Vec<Result<Vec<u8>, String>> {
    let mut results: Vec<Result<Vec<u8>, String>> = Vec::new();
    let mut pending: Vec<(usize, Value)> = effects.iter().cloned().enumerate().collect();
    results.resize_with(effects.len(), || Err("the request was not run".into()));
    while !pending.is_empty() {
        let mut wave = Vec::new();
        let mut rest = Vec::new();
        let mut used: std::collections::BTreeMap<i64, i64> = std::collections::BTreeMap::new();
        for (index, request) in pending.drain(..) {
            let lane = match request.get("lane") { Some(Value::Num(value)) => value.parse::<i64>().unwrap_or(0), _ => 0 };
            let limit = match request.get("lane_limit") { Some(Value::Num(value)) => value.parse::<i64>().unwrap_or(1), _ => 1 }.max(1);
            let count = used.entry(lane).or_insert(0);
            if *count < limit {
                *count += 1;
                wave.push((index, request));
            } else {
                rest.push((index, request));
            }
        }
        pending = rest;
        if wave.is_empty() { break; }
        let mut handles = Vec::new();
        for (index, request) in wave {
            handles.push((index, std::thread::spawn(move || fetch(&request))));
        }
        for (index, handle) in handles {
            results[index] = handle.join().unwrap_or_else(|_| Err("the request thread did not finish".into()));
        }
    }
    results
}

fn main() {
    let root = std::env::current_dir().expect("project cwd");
    let root = root.to_str().expect("UTF-8 project path");
    let scratch = Scratch(twin::create_scratch(std::path::Path::new(root), "parallel-mode"));
    let workspace = scratch.0.to_str().expect("UTF-8 workspace");
    // The product binary and the report name can be named on the command line,
    // so the same proof runs against another build of the product.
    let arguments: Vec<String> = std::env::args().collect();
    let binary = match arguments.get(1) {
        Some(path) => Path::new(path).to_path_buf(),
        None => Path::new(root).join("output/desktop/RLLM-Desktop.exe"),
    };
    let group = arguments.get(2).cloned().unwrap_or_else(|| "parallel_mode".into());
    assert!(binary.exists(), "the desktop executable is missing: {}", binary.display());

    let routes = Arc::new(Mutex::new(Routes {
        primary_draft: PRIMARY_DRAFT.into(),
        second_draft: PRIMARY_DRAFT.into(),
        merge_reply: "Paris is the capital of France.".into(),
        second_down: false,
    }));
    let peer = spawn_peer(Arc::clone(&routes));
    let mut product = Controller::spawn_at(&binary, root);
    let mut checks = Vec::new();

    // --- Agreeing drafts -----------------------------------------------------
    let base = prepared(&mut product, workspace, &peer, true);
    let mark = peer.requests().len();
    let agree = turn(&mut product, &base, workspace, &peer, mark);
    check(&mut checks, "one turn dispatches both model requests together",
        agree.requests == 2
            && agree.effects.first().map(|effect| text(effect, "kind") == "parallel").unwrap_or(false)
            && agree.effects.first().and_then(|effect| effect.get("requests")).map(|requests| requests.arr().len() == 2).unwrap_or(false));
    check(&mut checks, "both drafts carry the same question to different models",
        agree.primary_body.contains(QUESTION) && agree.secondary_body.contains(QUESTION)
            && agree.primary_path.starts_with("/primary") && agree.secondary_path.starts_with("/second"));
    check(&mut checks, "the two drafts are in flight at the same time",
        agree.overlapped);
    check(&mut checks, "agreeing drafts merge without a web search",
        agree.searches == 0 && agree.pages == 0 && agree.merge_body.contains("do not differ materially"));
    check(&mut checks, "the merged reply reports no discrepancy",
        agree.reply.contains("Discrepancy: no") && agree.reply.contains("merged; no material discrepancy")
            && agree.reply.contains("Paris is the capital of France."));

    // --- The profile setting is stored with the profile, and the editor offers it
    // The agent editor is the product's own surface: the twin opens it, reads
    // the fields it renders, and then lets the product's save action store the
    // setting on the profile.
    {
        let base = prepared(&mut product, workspace, &peer, false);
        let listed = step(&mut product, Some(&base), "agents", obj(vec![]), workspace);
        let list_ui = listed.get("ui").map(|ui| ui.to_string()).unwrap_or_default();
        let editor = step(&mut product, Some(&state(&listed).clone()), "agent_edit:0", obj(vec![]), workspace);
        let editor_ui = editor.get("ui").map(|ui| ui.to_string()).unwrap_or_default();
        check(&mut checks, "the agent profile list is reachable from the product's menu",
            list_ui.contains("Agent profiles") && list_ui.contains("General"));
        check(&mut checks, "the agent editor offers the parallel setting",
            editor_ui.contains("Parallel mode") && editor_ui.contains("Second model")
                && editor_ui.contains("Research a discrepancy on the web"));
        // The editor buffer is what the UI writes; the product's own save
        // action stores the setting on the profile.
        let mut edited = state(&editor).clone();
        put(&mut edited, "item_index", n("0"));
        put(&mut edited, "edit", obj(vec![
            ("name".into(), s("General")),
            ("model".into(), s("0")),
            ("tools".into(), s("")),
            ("instructions".into(), s("")),
            ("investigation_preferences".into(), b(false)),
            ("parallel".into(), b(true)),
            ("parallel_model".into(), s("1")),
            ("parallel_grounding".into(), b(true)),
        ]));
        let saved = step(&mut product, Some(&edited), "agent_save", obj(vec![]), workspace);
        let saved_state = state(&saved).clone();
        let agents = saved_state.get("agents").cloned().unwrap_or(Value::Null);
        let profile = agents.arr().first().cloned().unwrap_or(Value::Null);
        check(&mut checks, "the product stores the parallel setting on the profile",
            flag(&profile, "parallel") && text(&profile, "parallel_model") == "1"
                && flag(&profile, "parallel_grounding"));
        check(&mut checks, "the saved profile keeps the second model it names",
            text(&profile, "parallel_model") == "1"
                && saved_state.get("profiles").map(|profiles| profiles.arr().len() == 2).unwrap_or(false)
                && saved_state.get("profiles").map(|profiles| text(&profiles.arr()[1], "model") == "second-model").unwrap_or(false));
    }

    // --- A material difference ----------------------------------------------
    {
        let mut routes = routes.lock().expect("routes");
        routes.second_draft = SECOND_DRAFT.into();
        routes.merge_reply = "The two drafts disagree. The source lists Paris as the capital of France, so this reply uses the primary draft.".into();
    }
    let base = prepared(&mut product, workspace, &peer, true);
    let mark = peer.requests().len();
    let differ = turn(&mut product, &base, workspace, &peer, mark);
    check(&mut checks, "a material difference triggers web research",
        differ.searches >= 1 && differ.search_query.contains("capital of France"));
    check(&mut checks, "the research reaches the source page",
        differ.pages >= 1 && differ.page_body.contains("Paris is the capital"));
    check(&mut checks, "the primary is asked to name the difference and explain the pick",
        differ.merge_body.contains("The drafts differ")
            && differ.merge_body.contains("PRIMARY DRAFT:")
            && differ.merge_body.contains("The capital of France is Paris.")
            && differ.merge_body.contains("The capital of France is Lyon.")
            && differ.merge_body.contains("127.0.0.1"));
    check(&mut checks, "the reply states the discrepancy and the chosen answer",
        differ.reply.contains("Discrepancy: yes") && differ.reply.contains("flagged in the reply")
            && differ.reply.contains("disagree"));
    check(&mut checks, "the reply records the source that was fetched",
        differ.reply.contains("127.0.0.1") && differ.record_sources >= 1);

    // --- The second model is unreachable ------------------------------------
    {
        let mut routes = routes.lock().expect("routes");
        routes.second_draft = SECOND_DRAFT.into();
        routes.merge_reply = "Paris is the capital of France.".into();
        routes.second_down = true;
    }
    let base = prepared(&mut product, workspace, &peer, true);
    let mark = peer.requests().len();
    let down = turn(&mut product, &base, workspace, &peer, mark);
    check(&mut checks, "an unreachable second model still delivers the reply",
        !down.reply.trim().is_empty() && down.reply.contains("unverified"));
    check(&mut checks, "the unverified reply keeps the primary answer",
        down.reply.contains("The capital of France is Paris."));
    check(&mut checks, "the unverified reply says the check did not complete",
        down.reply.contains("parallel check did not complete"));

    // --- The agreement decision, pair by pair --------------------------------
    routes.lock().expect("routes").second_down = false;
    let mut agreement: Vec<Value> = Vec::new();
    let mut agreement_failures = 0usize;
    for (name, primary, second, expected_difference) in AGREEMENT_CASES {
        {
            let mut routes = routes.lock().expect("routes");
            routes.primary_draft = (*primary).into();
            routes.second_draft = (*second).into();
            routes.merge_reply = "Paris is the capital of France.".into();
        }
        let base = prepared(&mut product, workspace, &peer, true);
        let mark = peer.requests().len();
        let outcome = turn(&mut product, &base, workspace, &peer, mark);
        let difference = outcome.searches > 0;
        if difference != *expected_difference { agreement_failures += 1; }
        agreement.push(obj(vec![
            ("case".into(), s(name)),
            ("primary".into(), s(primary)),
            ("second".into(), s(second)),
            ("expected_difference".into(), b(*expected_difference)),
            ("web_research".into(), b(difference)),
            ("reported".into(), s(if outcome.reply.contains("Discrepancy: yes") { "Discrepancy: yes" } else { "Discrepancy: no" })),
        ]));
    }
    check(&mut checks, "the agreement decision matches every draft pair",
        agreement_failures == 0);

    // --- A profile without the mode -----------------------------------------
    {
        let mut routes = routes.lock().expect("routes");
        routes.primary_draft = PRIMARY_DRAFT.into();
        routes.second_draft = PRIMARY_DRAFT.into();
        routes.merge_reply = "Paris is the capital of France.".into();
        routes.second_down = false;
    }
    let plain = prepared(&mut product, workspace, &peer, false);
    let mark = peer.requests().len();
    let single = turn(&mut product, &plain, workspace, &peer, mark);
    eprintln!("PLAIN REPLY >>>{}<<<", single.reply);
    check(&mut checks, "a profile without parallel mode sends one model request",
        single.requests == 1 && single.effects.first().map(|effect| text(effect, "kind") == "network").unwrap_or(false)
            && single.effects.first().map(|effect| text(effect, "purpose") == "model").unwrap_or(false));
    check(&mut checks, "a profile without parallel mode keeps the ordinary reply",
        single.reply.contains("The capital of France is Paris.") && !single.reply.contains("Parallel check")
            && single.searches == 0);

    product.finish();
    let failures = FAILED.lock().expect("failures").clone();
    let passed = checks.len() - failures.len();
    let report = obj(vec![
        ("passed".into(), n(&passed.to_string())),
        ("checks".into(), n(&checks.len().to_string())),
        ("failed".into(), Value::Arr(failures.iter().map(|name| s(name)).collect())),
        ("check_names".into(), Value::Arr(checks.iter().map(|name| s(name)).collect())),
        ("scope".into(), s(SCOPE)),
        ("product_sha256".into(), s(&twin::sha256_bytes(&std::fs::read(&binary).expect("product bytes")))),
        ("agree".into(), agree.effect.clone()),
        ("agree_reply".into(), s(&agree.reply)),
        ("agree_record".into(), agree.record.clone()),
        ("agree_searches".into(), n(&agree.searches.to_string())),
        ("agree_pages".into(), n(&agree.pages.to_string())),
        ("agree_requests".into(), n(&agree.requests.to_string())),
        ("disagree".into(), differ.effect.clone()),
        ("disagree_reply".into(), s(&differ.reply)),
        ("disagree_record".into(), differ.record.clone()),
        ("disagree_searches".into(), n(&differ.searches.to_string())),
        ("disagree_pages".into(), n(&differ.pages.to_string())),
        ("disagree_requests".into(), n(&differ.requests.to_string())),
        ("disagree_search_query".into(), s(&differ.search_query)),
        ("disagree_page_excerpt".into(), s(&differ.page_body.chars().take(600).collect::<String>())),
        ("second_down".into(), down.effect.clone()),
        ("second_down_reply".into(), s(&down.reply)),
        ("second_down_record".into(), down.record.clone()),
        ("second_down_searches".into(), n(&down.searches.to_string())),
        ("second_down_pages".into(), n(&down.pages.to_string())),
        ("parallel_off".into(), single.effect.clone()),
        ("parallel_off_reply".into(), s(&single.reply)),
        ("parallel_off_searches".into(), n(&single.searches.to_string())),
        ("parallel_off_pages".into(), n(&single.pages.to_string())),
        ("parallel_off_requests".into(), n(&single.requests.to_string())),
        ("agreement".into(), Value::Arr(agreement)),
        ("peer_requests".into(), Value::Arr(peer.requests().iter().map(|entry| obj(vec![
            ("path".into(), s(&entry.path)),
            ("body".into(), s(&entry.body)),
        ])).collect())),
    ]);
    twin::report_value(&group, &report, true);
    println!("{}", twin::pretty(&report));
    if !failures.is_empty() {
        eprintln!("{} of {} checks failed: {}", failures.len(), checks.len(), failures.join("; "));
        std::process::exit(1);
    }
}

struct Outcome {
    effects: Vec<Value>,
    effect: Value,
    requests: usize,
    primary_path: String,
    primary_body: String,
    secondary_path: String,
    secondary_body: String,
    merge_body: String,
    search_query: String,
    page_body: String,
    searches: usize,
    pages: usize,
    reply: String,
    record_sources: usize,
    record: Value,
    overlapped: bool,
}

fn turn(product: &mut Controller, base: &Value, workspace: &str, peer: &Peer, mark: usize) -> Outcome {
    let mut current = base.clone();
    let mut effects: Vec<Value> = Vec::new();
    let second_down = peer.second_down();
    let mut action = "send";
    let mut inputs = obj(vec![("draft".into(), s(QUESTION))]);
    let mut requests = 0usize;
    let mut primary_path = String::new();
    let mut primary_body = String::new();
    let mut secondary_path = String::new();
    let mut secondary_body = String::new();
    let mut merge_body = String::new();
    let mut search_query = String::new();
    let mut page_body = String::new();
    for _ in 0..24 {
        let mut found = Vec::new();
        duplicates(&current, "state", &mut found);
        if !found.is_empty() { eprintln!("duplicate keys before {action}: {found:?}"); }
        let reply = step(product, Some(&current), action, inputs.clone(), workspace);
        current = state(&reply).clone();
        let effect = reply.get("effect").cloned().unwrap_or(Value::Null);
        if effect == Value::Null { break; }
        effects.push(effect.clone());
        let kind = text(&effect, "kind");
        if kind == "parallel" {
            let list = effect.get("requests").map(|value| value.arr().clone()).unwrap_or_default();
            requests += list.len();
            for request in &list {
                let path = request_path(request);
                let body = request_body(request);
                if path.starts_with("/primary") {
                    primary_path = path.clone();
                    primary_body = body.clone();
                } else {
                    secondary_path = path.clone();
                    secondary_body = body.clone();
                }
            }
            let bodies = fetch_pair(&list);
            let mut results = Vec::new();
            for (index, outcome) in bodies.into_iter().enumerate() {
                let lane_path = list.get(index).map(request_path).unwrap_or_default();
                match outcome {
                    Ok(bytes) => results.push(obj(vec![("ok".into(), b(true)), ("data".into(), s(&twin::b64_encode(&bytes)))])),
                    Err(error) => results.push(obj(vec![("ok".into(), b(false)), ("error".into(), s(&error))])),
                }
                if second_down && lane_path.starts_with("/second") {
                    let last = results.len() - 1;
                    if let Value::Obj(fields) = &mut results[last] {
                        fields.retain(|(name, _)| name != "data" && name != "ok");
                        fields.push(("ok".into(), b(false)));
                        fields.push(("error".into(), s("connection refused")));
                    }
                }
            }
            action = "parallel_result";
            inputs = obj(vec![
                ("purpose".into(), s("parallel")),
                ("consult".into(), effect.get("consult").cloned().unwrap_or(Value::Null)),
                ("results".into(), Value::Arr(results)),
            ]);
            continue;
        }
        if kind == "network" {
            let purpose = text(&effect, "purpose");
            let ticket = text(&effect, "model_ticket");
            let path = request_path(&effect);
            let body = request_body(&effect);
            match purpose.as_str() {
                "model" => {
                    if body.contains("PRIMARY DRAFT:") {
                        // The adjudication request carries both drafts; it is
                        // not one of the drafts.
                        merge_body = body.clone();
                    } else {
                        // A turn that is not in parallel mode asks its one
                        // model through a single network effect.
                        requests += 1;
                        if path.starts_with("/primary") && primary_body.is_empty() {
                            primary_path = path.clone();
                            primary_body = body.clone();
                        } else if path.starts_with("/second") && secondary_body.is_empty() {
                            secondary_path = path.clone();
                            secondary_body = body.clone();
                        }
                    }
                    if path.starts_with("/second") && second_down {
                        action = "failure";
                        inputs = obj(vec![
                            ("purpose".into(), s("model")),
                            ("model_ticket".into(), s(&ticket)),
                            ("error".into(), s("connection refused")),
                            ("sent".into(), b(true)),
                        ]);
                        continue;
                    }
                    let bytes = fetch(&effect).unwrap_or_default();
                    action = "network_result";
                    inputs = obj(vec![
                        ("purpose".into(), s("model")),
                        ("model_ticket".into(), s(&ticket)),
                        ("data".into(), s(&twin::b64_encode(&bytes))),
                    ]);
                    continue;
                }
                "parallel_ground" => {
                    search_query.push_str(&decode(&query_of(&path)));
                    search_query.push('\n');
                    let bytes = fetch(&effect).unwrap_or_default();
                    action = "network_result";
                    inputs = obj(vec![
                        ("purpose".into(), s("parallel_ground")),
                        ("model_ticket".into(), s(&ticket)),
                        ("data".into(), s(&twin::b64_encode(&bytes))),
                    ]);
                    continue;
                }
                "parallel_page" => {
                    let bytes = fetch(&effect).unwrap_or_default();
                    let raw = String::from_utf8_lossy(&bytes).to_string();
                    if let Some(index) = raw.find("\r\n\r\n") {
                        page_body = raw[index + 4..].to_string();
                    }
                    action = "network_result";
                    inputs = obj(vec![
                        ("purpose".into(), s("parallel_page")),
                        ("model_ticket".into(), s(&ticket)),
                        ("data".into(), s(&twin::b64_encode(&bytes))),
                    ]);
                    continue;
                }
                _ => break,
            }
        }
        break;
    }
    let reply = last_reply(&current);
    let seen = peer.since(mark);
    let searches = seen.iter().filter(|entry| entry.path.starts_with("/search")).count();
    let pages = seen.iter().filter(|entry| entry.path.starts_with("/page")).count();
    let record_sources = last_record(&current)
        .map(|record| record.get("sources").map(|sources| sources.arr().len()).unwrap_or(0)).unwrap_or(0);
    let record = last_record(&current).unwrap_or(Value::Null);
    // Both drafts are in flight together when the second request reached the peer
    // before the first request's answer was written.
    let overlapped = seen.iter().filter(|entry| entry.path.starts_with("/primary") && !entry.merge).any(|primary| {
        seen.iter().filter(|entry| entry.path.starts_with("/second") && !entry.merge).any(|second| second.at_micros < primary.sent_micros)
    });
    Outcome {
        effects: effects.clone(),
        effect: effects.last().cloned().unwrap_or(Value::Null),
        requests,
        primary_path,
        primary_body,
        secondary_path,
        secondary_body,
        merge_body,
        search_query,
        page_body,
        searches,
        pages,
        reply,
        record_sources,
        record,
        overlapped,
    }
}

fn request_path(effect: &Value) -> String {
    let wire = text(effect, "wire");
    wire.lines().next().and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/").to_string()
}

fn request_body(effect: &Value) -> String {
    let wire = text(effect, "wire");
    match wire.find("\r\n\r\n") {
        Some(index) => wire[index + 4..].to_string(),
        None => String::new(),
    }
}

fn prepared(product: &mut Controller, workspace: &str, peer: &Peer, parallel: bool) -> Value {
    let resumed = step(product, None, "resume", obj(vec![]), workspace);
    let mut current = state(&resumed).clone();
    let mut found = Vec::new();
    duplicates(&current, "state", &mut found);
    if !found.is_empty() { eprintln!("duplicate keys in the resumed state: {found:?}"); }
    let primary = obj(vec![
        ("name".into(), s("Primary model")),
        ("endpoint".into(), s(&format!("http://127.0.0.1:{}/primary", peer.port))),
        ("protocol".into(), s("chat")),
        ("model".into(), s("primary-model")),
        ("plain".into(), b(true)),
        ("stream".into(), b(false)),
        ("agent_role".into(), s("both")),
    ]);
    let second = obj(vec![
        ("name".into(), s("Second model")),
        ("endpoint".into(), s(&format!("http://127.0.0.1:{}/second", peer.port))),
        ("protocol".into(), s("chat")),
        ("model".into(), s("second-model")),
        ("plain".into(), b(true)),
        ("stream".into(), b(false)),
        ("agent_role".into(), s("both")),
    ]);
    put(&mut current, "profiles", Value::Arr(vec![primary, second]));
    let mut agent = obj(vec![
        ("name".into(), s("General")),
        ("model".into(), s("0")),
        ("tools".into(), s("")),
        ("instructions".into(), s("")),
        ("investigation_preferences".into(), b(false)),
    ]);
    if parallel {
        put(&mut agent, "parallel", b(true));
        put(&mut agent, "parallel_model", s("1"));
        put(&mut agent, "parallel_grounding", b(true));
    }
    put(&mut current, "agents", Value::Arr(vec![agent]));
    put(&mut current, "agent_selected", n("0"));
    put(&mut current, "selected", n("0"));
    put(&mut current, "web", obj(vec![("search_url".into(), s(&format!("http://127.0.0.1:{}/search?q={{query}}", peer.port)))]));
    let opened = step(product, Some(&current), "new", obj(vec![]), workspace);
    let mut opened_state = state(&opened).clone();
    let active = text(&opened_state, "active");
    if !active.is_empty() {
        if let Some(Value::Arr(chats)) = opened_state.get("chats").cloned() {
            let mut updated = chats;
            for chat in updated.iter_mut() {
                if text(chat, "id") == active {
                    put(chat, "primary_connection", n("0"));
                    put(chat, "agent_profile", n("0"));
                }
            }
            put(&mut opened_state, "chats", Value::Arr(updated));
        }
    }
    opened_state
}

fn last_reply(state: &Value) -> String {
    let active = text(state, "active");
    let Some(Value::Arr(chats)) = state.get("chats") else { return String::new() };
    for chat in chats {
        if text(chat, "id") != active { continue; }
        let Some(Value::Arr(messages)) = chat.get("messages") else { return String::new() };
        for message in messages.iter().rev() {
            if text(message, "role") == "assistant" { return text(message, "content"); }
        }
    }
    String::new()
}

fn last_record(state: &Value) -> Option<Value> {
    let active = text(state, "active");
    let chats = state.get("chats")?.arr();
    for chat in chats {
        if text(chat, "id") != active { continue; }
        let messages = chat.get("messages")?.arr();
        for message in messages.iter().rev() {
            if text(message, "role") == "assistant" {
                if let Some(record) = message.get("verification") { return Some(record.clone()); }
            }
        }
    }
    None
}

fn state(value: &Value) -> &Value { value.get("state").expect("product state") }

/// One event through the product's own operation envelope. A refusal is
/// reported here with the action that caused it, so a product error names the
/// step instead of ending the run without a trace.
fn step(product: &mut Controller, current: Option<&Value>, action: &str, inputs: Value, workspace: &str) -> Value {
    let envelope = obj(vec![
        ("op".into(), s("event")),
        ("state".into(), current.cloned().unwrap_or(Value::Null)),
        ("action".into(), s(action)),
        ("inputs".into(), inputs),
        ("root".into(), s(workspace)),
    ]);
    eprintln!("TRACE action={action}");
    let reply = product.send(&envelope);
    if let Some(Value::Str(error)) = reply.get("error") {
        eprintln!("TRACE action={action} refused: {error}");
        panic!("the product refused the {action} envelope: {error}");
    }
    reply.get("value").cloned().expect("the event reply carries no value")
}
/// Every repeated object key in a value, so a duplicate that the product
/// refuses can be named instead of guessed at.
fn duplicates(value: &Value, path: &str, found: &mut Vec<String>) {
    match value {
        Value::Obj(fields) => {
            let mut seen: Vec<&String> = Vec::new();
            for (name, item) in fields {
                if seen.contains(&name) { found.push(format!("{path}.{name}")); }
                seen.push(name);
                duplicates(item, &format!("{path}.{name}"), found);
            }
        }
        Value::Arr(items) => {
            for (index, item) in items.iter().enumerate() { duplicates(item, &format!("{path}[{index}]"), found); }
        }
        _ => {}
    }
}
fn text(value: &Value, key: &str) -> String {
    match value.get(key) { Some(Value::Str(value)) => value.clone(), _ => String::new() }
}
fn flag(value: &Value, key: &str) -> bool {
    matches!(value.get(key), Some(Value::Bool(true)))
}
fn put(value: &mut Value, key: &str, replacement: Value) {
    let Value::Obj(fields) = value else { panic!("state is not an object") };
    if let Some((_, prior)) = fields.iter_mut().find(|(name, _)| name == key) { *prior = replacement; }
    else { fields.push((key.into(), replacement)); }
}
/// A failed check is recorded and the run continues, so one report carries every
/// outcome instead of stopping at the first difference.
fn check(checks: &mut Vec<String>, name: &str, passed: bool) {
    if !passed {
        eprintln!("CHECK FAILED: {name}");
        FAILED.lock().expect("failures").push(name.into());
    }
    checks.push(name.into());
}

static FAILED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
