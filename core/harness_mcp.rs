use super::*;
use std::io::Write;
use std::sync::{mpsc, Arc, Mutex};

#[derive(Default)]
struct TaskRequests {
    queued: Vec<(Json, bool)>,
    active: Option<Json>,
}

fn task_request_id(request: &Json) -> Option<&Json> {
    let id = get(request, "id");
    (id != &Null && text(request, "method") == "tools/call").then_some(id)
}

pub(super) fn serve(state: &mut Json, vault: &Vault, root: &str) -> Result<()> {
    serve_io(
        state,
        vault,
        root,
        || std::io::stdin().lock(),
        std::io::BufWriter::new(std::io::stdout()),
    )
}

pub(super) fn serve_io<F, R, W>(
    state: &mut Json,
    vault: &Vault,
    root: &str,
    make_reader: F,
    mut writer: W,
) -> Result<()>
where
    F: FnOnce() -> R + Send + 'static,
    R: std::io::BufRead,
    W: Write,
{
    let mut initialized = false;
    let mut ready = false;
    let tasks = Arc::new(Mutex::new(TaskRequests::default()));
    let reading = Arc::clone(&tasks);
    let (send, receive) = mpsc::sync_channel(8);
    std::thread::Builder::new().spawn(move || {
        let mut reader = make_reader();
        loop {
            let line = match next_line_bounded(&mut reader, 8 * 1024 * 1024) {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(error) => {
                    let _ = send.send(Err(error));
                    break;
                }
            };
            if line.trim().is_empty() { continue; }
            let request = parse(line.trim());
            if let Ok(request) = &request {
                if get(request, "id") == &Null && text(request, "method") == "notifications/cancelled" {
                    let request_id = get(get(request, "params"), "requestId");
                    let mut tasks = reading.lock().unwrap();
                    if tasks.active.as_ref() == Some(request_id) {
                        set_cancel_flag(true);
                    } else if let Some((_, cancelled)) = tasks.queued.iter_mut().find(|(id, _)| id == request_id) {
                        *cancelled = true;
                    }
                    continue;
                }
                if let Some(id) = task_request_id(request) {
                    reading.lock().unwrap().queued.push((id.clone(), false));
                }
            }
            if send.send(Ok(request)).is_err() { break; }
        }
    }).map_err(|error| format!("MCP input: {error}"))?;
    for item in receive {
        let response = match item? {
            Ok(request) => {
                let params = get(&request, "params");
                let tracking = task_request_id(&request).is_some_and(|id| {
                    let mut tasks = tasks.lock().unwrap();
                    let cancelled = tasks.queued.iter().position(|(queued, _)| queued == id)
                        .is_some_and(|index| tasks.queued.remove(index).1);
                    if ready {
                        tasks.active = Some(id.clone());
                        set_cancel_flag(cancelled);
                    }
                    ready
                });
                let token = get(get(params, "_meta"), "progressToken");
                let mut progress = 0u64;
                let mut progress_stopped = false;
                let response = handle(state, vault, root, &request, &mut initialized, &mut ready, &mut |message| {
                    if !matches!(token, Str(_) | Num(_)) || progress_stopped { return; }
                    progress += 1;
                    let update = obj(vec![
                        ("jsonrpc", s("2.0")),
                        ("method", s("notifications/progress")),
                        ("params", obj(vec![("progressToken", token.clone()),
                            ("progress", Num(progress.to_string())), ("message", s(message))])),
                    ]);
                    match write_message(&mut writer, &update) {
                        Ok(PipeWrite::Written) => {}
                        Ok(PipeWrite::Closed) | Err(_) => progress_stopped = true,
                    }
                });
                if tracking {
                    let mut tasks = tasks.lock().unwrap();
                    tasks.active = None;
                    set_cancel_flag(false);
                }
                response
            }
            Err(error) => Some(rpc_error(&Null, -32700, &format!("Parse error: {error}"))),
        };
        if let Some(response) = response {
            if matches!(write_message(&mut writer, &response)?, PipeWrite::Closed) {
                break;
            }
        }
    }
    Ok(())
}

enum PipeWrite {
    Written,
    Closed,
}

fn write_message(writer: &mut impl Write, message: &Json) -> Result<PipeWrite> {
    match writeln!(writer, "{}", message.string()).and_then(|_| writer.flush()) {
        Ok(()) => Ok(PipeWrite::Written),
        Err(error) if is_pipe_closed(&error) => Ok(PipeWrite::Closed),
        Err(error) => Err(error.to_string()),
    }
}

fn handle(state: &mut Json, vault: &Vault, root: &str, request: &Json, initialized: &mut bool, ready: &mut bool, report: &mut dyn FnMut(&str)) -> Option<Json> {
    let method = text(request, "method");
    let id = get(request, "id");
    if id == &Null {
        if method == "notifications/initialized" && *initialized {
            *ready = true;
        }
        return None;
    }
    let result = if method == "initialize" {
        *initialized = true;
        Ok(obj(vec![
            ("protocolVersion", s("2025-03-26")),
            ("capabilities", obj(vec![("tools", obj(vec![]))])),
            ("serverInfo", obj(vec![("name", s("RLLM")), ("version", s("1"))])),
            ("instructions", s("List saved connections, send a task to a named connection, or operate on supplied package data. Credentials are not exposed.")),
        ]))
    } else if !*ready {
        Err("Initialize the session and send notifications/initialized first".into())
    } else {
        match method.as_str() {
            "ping" => Ok(obj(vec![])),
            "tools/list" => Ok(obj(vec![("tools", Arr(tool_definitions()))])),
            "tools/call" => call(state, vault, root, get(request, "params"), report),
            _ => Err(format!("Method {method} is not supported")),
        }
    };
    Some(match result {
        Ok(value) => obj(vec![("jsonrpc", s("2.0")), ("id", id.clone()), ("result", value)]),
        Err(error) => rpc_error(id, -32601, &error),
    })
}

fn tool_definitions() -> Vec<Json> {
    let mut tools = vec![
        tool("connections", "List saved connection names and model ids. Credentials and endpoints are not included.", &[], vec![]),
        tool("agent_task", "Start a new conversation on the named saved connection or resume the active unfinished conversation, and return the answer or pending review.", &[], vec![
            ("name", obj(vec![("type", s("string")), ("description", s("Exact saved connection name (required when starting a new task)"))])),
            ("task", obj(vec![("type", s("string")), ("description", s("The task text (required when starting a new task)"))])),
            ("mode", obj(vec![("type", s("string")), ("enum", Arr(MODES.iter().map(|mode| s(mode)).collect())), ("description", s("Optional permission mode for this task. Saved tool limits and review rules still apply."))])),
            ("resume", obj(vec![("type", s("boolean")), ("description", s("Resume the active unfinished MCP conversation instead of starting a new one."))])),
        ]),
        tool(
            "rea",
            "Call the native REA core compiled into this process and return that core's own result. No external REA executable is required. action route with path reads the subject's own bytes and returns the family they show, the observations that decided it, the core operations that fit that family and the traps that family hides; it is the shortest way to choose the right operations instead of reading the whole catalog. action list returns every live tool. samsung_tv_* and lg_tv_* are listed with the built-in tools; install_playbook name=samsung_tv or name=lg_tv before a call. action schema with name returns one description and inputSchema. action catalog returns the raw tools/list result. A call is name plus arguments. When a REA MCP server is configured (action offload_configure with url http://host:port/mcp and token, or RLLM_REA_MCP_URL and RLLM_REA_MCP_TOKEN), work this device cannot finish is offloaded to it automatically and the result carries rllm_execution; add execution \"remote\" or \"local\" to choose. action offload_status reports detection and offload_clear removes it. Without a server every tool still runs on this device.",
            &[],
            vec![
                ("action", obj(vec![("type", s("string")), ("description", s("route, discover, list, schema, catalog, offload_status, offload_configure, offload_clear, or omit for a named call"))])),
                ("query", obj(vec![("type", s("string")), ("description", s("discover: search query for progressive tool discovery via discover_tools"))])),
                ("category", obj(vec![("type", s("string")), ("description", s("discover: optional tool category filter"))])),
                ("limit", obj(vec![("type", s("integer")), ("description", s("discover: maximum number of matching tools to return"))])),
                ("include_schema", obj(vec![("type", s("boolean")), ("description", s("discover: include full inputSchema for each returned tool"))])),
                ("path", obj(vec![("type", s("string")), ("description", s("Absolute path of the subject to route from its own bytes"))])),
                ("execution", obj(vec![("type", s("string")), ("enum", Arr(vec![s("auto"), s("local"), s("remote")])), ("description", s("Where a named call runs when a REA MCP server is configured; auto by default"))])),
                ("url", obj(vec![("type", s("string")), ("description", s("offload_configure: REA MCP server URL, http://host:port/mcp"))])),
                ("token", obj(vec![("type", s("string")), ("description", s("offload_configure: bearer token the server expects (REA_MCP_TOKEN)"))])),
                ("prefer", obj(vec![("type", s("string")), ("enum", Arr(vec![s("auto"), s("local"), s("remote")])), ("description", s("offload_configure: default execution"))])),
                ("name", obj(vec![("type", s("string")), ("description", s("REA tool name"))])),
                ("arguments", obj(vec![("type", s("object")), ("description", s("Arguments object the REA tool accepts"))])),
            ],
        ),
    ];
    tools.extend(super::apk_build::TOOLS.iter().map(|name| package_tool(name)));
    tools.push(tool(
        crate::device_tools::TOOL,
        "Install, invoke, list, inspect, disable, or roll back REA GAP-8 device tools under the RLLM data root. Secrets use sealed slots and are never returned.",
        &[("action", "install, invoke, list, inspect, disable, or rollback")],
        vec![
            ("tool_id", obj(vec![("type", s("string")), ("description", s("Installed device tool id"))])),
            ("blueprint", obj(vec![("description", s("Secret-free blueprint object or JSON string"))])),
            ("usage_recipe", obj(vec![("type", s("string")), ("description", s("Human usage recipe markdown"))])),
            ("tool_rs", obj(vec![("type", s("string")), ("description", s("Std-only Rust source for the tool"))])),
            ("sha256", obj(vec![("type", s("string")), ("description", s("Hex SHA-256 of tool_rs or prebuilt bytes"))])),
            ("target_triple", obj(vec![("type", s("string")), ("description", s("Rust target triple for the binary"))])),
            ("args", obj(vec![("type", s("object")), ("description", s("JSON arguments for invoke --run"))])),
            ("data_root", obj(vec![("type", s("string")), ("description", s("Optional RLLM data root override"))])),
        ],
    ));
    tools.push(tool(
        crate::rea_workshop_bridge::TOOL,
        "Bridge to REA GAP-8 workshop tools: lookup blueprints, start or resume sessions, harvest lkg artifacts into device_tool install, and submit sanitized live-capture mismatches.",
        &[("action", "lookup_blueprint, start_or_resume, harvest_artifact, submit_live_mismatch, submit_mismatch_and_refine, or workshop_stop")],
        vec![
            ("device_class", obj(vec![("type", s("string")), ("description", s("Device class for blueprint lookup"))])),
            ("protocol_hint", obj(vec![("type", s("string")), ("description", s("Protocol hint for blueprint lookup"))])),
            ("session_id", obj(vec![("type", s("string")), ("description", s("REA workshop session id"))])),
            ("subject_paths", obj(vec![("type", s("array")), ("description", s("Subject paths for workshop start/resume"))])),
            ("goal", obj(vec![("type", s("string")), ("description", s("Workshop goal"))])),
            ("read_only_target", obj(vec![("type", s("boolean")), ("description", s("Whether the workshop target is read-only"))])),
            ("blueprint_id", obj(vec![("type", s("string")), ("description", s("Blueprint id for capture ingest"))])),
            ("capture_format", obj(vec![("type", s("string")), ("description", s("Capture format label"))])),
            ("wire_trace", obj(vec![("type", s("string")), ("description", s("Raw failing wire trace to scrub and ingest"))])),
            ("observed_error", obj(vec![("type", s("string")), ("description", s("Observed live error text"))])),
            ("expected_outcome", obj(vec![("type", s("string")), ("description", s("Expected successful outcome"))])),
            ("scrubbed_frames", obj(vec![("type", s("array")), ("description", s("Optional additional capture frames"))])),
            ("data_root", obj(vec![("type", s("string")), ("description", s("Optional RLLM data root override"))])),
        ],
    ));
    tools.push(tool(
        crate::runtime_loop::TOOL,
        "Plane B center runtime loop: run goals with REA escalation, live measurement, playbook consolidation, and hash-chained ledger.",
        &[("action", "run_goal, status, resume, record_outcome, or ledger")],
        vec![
            ("goal", obj(vec![("type", s("string")), ("description", s("Goal text for run_goal"))])),
            ("device_class", obj(vec![("type", s("string")), ("description", s("Device class required by the goal"))])),
            ("protocol_hint", obj(vec![("type", s("string")), ("description", s("Protocol hint for tool/blueprint lookup"))])),
            ("host", obj(vec![("type", s("string")), ("description", s("Live device host"))])),
            ("port", obj(vec![("type", s("string")), ("description", s("Live device port"))])),
            ("command", obj(vec![("type", s("string")), ("description", s("Control command such as set_power"))])),
            ("command_value", obj(vec![("type", s("string")), ("description", s("Control command value such as on"))])),
            ("workshop_host", obj(vec![("type", s("string")), ("description", s("Optional REA workshop loopback host"))])),
            ("workshop_port", obj(vec![("type", s("string")), ("description", s("Optional REA workshop loopback port"))])),
            ("goal_id", obj(vec![("type", s("string")), ("description", s("Persisted goal id for status/resume/record_outcome"))])),
            ("instructions", obj(vec![("type", s("string")), ("description", s("Candidate playbook instructions for record_outcome"))])),
            ("pass_rate", obj(vec![("type", s("number")), ("description", s("Measured pass rate for record_outcome"))])),
            ("cosmetic", obj(vec![("type", s("boolean")), ("description", s("Force a zero-churn cosmetic revision check"))])),
            ("data_root", obj(vec![("type", s("string")), ("description", s("Optional RLLM data root override"))])),
        ],
    ));
    tools.push(tool(
        crate::application::traffic_map::TOOL,
        crate::application::traffic_map::REFERENCE,
        &[("action", "ingest, classify_waf, label, link, delete, remove, list, search, query, export, import, surface_params, or compare_identity")],
        vec![
            ("id", obj(vec![("type", s("string")), ("description", s("Recorded exchange id for label, link, delete, or remove"))])),
            ("method", obj(vec![("type", s("string")), ("description", s("HTTP method for ingest"))])),
            ("url", obj(vec![("type", s("string")), ("description", s("HTTP URL for ingest"))])),
            ("status", obj(vec![("type", s("integer")), ("description", s("Recorded HTTP status code (100-599) for ingest or classify_waf"))])),
            ("request_digest", obj(vec![("type", s("string")), ("description", s("64-hex SHA-256 request digest for ingest"))])),
            ("response_digest", obj(vec![("type", s("string")), ("description", s("64-hex SHA-256 response digest for ingest"))])),
            ("role", obj(vec![("type", s("string")), ("description", s("Optional session role label"))])),
            ("credential", obj(vec![("type", s("string")), ("description", s("Optional session credential label (not a secret)"))])),
            ("finding", obj(vec![("type", s("string")), ("description", s("Optional findings evidence id"))])),
            ("response_headers", obj(vec![("description", s("Optional recorded HTTP response headers (object or array) for capture-time passive WAF classification; values are never stored"))])),
            ("response_cookies", obj(vec![("type", s("array")), ("description", s("Optional recorded HTTP response cookie names for capture-time passive WAF classification; values are never stored"))])),
            ("response_body", obj(vec![("type", s("string")), ("description", s("Optional recorded HTTP response body text (<=64 KiB prefix scanned) for capture-time passive WAF classification; body text is never stored"))])),
            ("waf", obj(vec![("type", s("object")), ("description", s("Optional pre-classified passive WAF assessment (waf-passive-v1)"))])),
            ("host", obj(vec![("type", s("string")), ("description", s("Host filter for list, search, query, delete, or remove"))])),
            ("path", obj(vec![("type", s("string")), ("description", s("Path filter for list, search, or query"))])),
            ("waf_vendor", obj(vec![("type", s("string")), ("description", s("Optional passive WAF vendor filter (any, cloudflare, aws-waf, akamai, imperva, modsecurity-crs, safeline, alibaba-cloud-waf)"))])),
            ("limit", obj(vec![("type", s("integer")), ("description", s("Optional result limit for list (1-100)"))])),
            ("document", obj(vec![("type", s("string")), ("description", s("Session map JSON document for import"))])),
            ("input", obj(vec![("type", s("string")), ("description", s("URL, query, or form body for surface_params"))])),
            ("left", obj(vec![("type", s("string")), ("description", s("Hex body for compare_identity"))])),
            ("right", obj(vec![("type", s("string")), ("description", s("Hex body for compare_identity"))])),
            ("left_encoding", obj(vec![("type", s("string")), ("description", s("Optional encoding for compare_identity left"))])),
            ("right_encoding", obj(vec![("type", s("string")), ("description", s("Optional encoding for compare_identity right"))])),
        ],
    ));
    tools
}

fn package_tool(name: &str) -> Json {
    const APK: (&str, &str) = ("apk_b64", "Base64-encoded APK bytes");
    const REPLACEMENT: &[(&str, &str)] = &[APK, ("old", "Exact existing text"), ("new", "Replacement text")];
    let dex_entry = || ("dex_entry", obj(vec![("type", s("string")), ("default", s("classes.dex"))]));
    let optional_apk = || (APK.0, obj(vec![("type", s("string")), ("description", s(APK.1))]));
    let alignment = || ("alignment", obj(vec![("type", s("integer")), ("default", Num("4".into()))]));
    match name {
        "apk_unpack" => tool(name, "Return archive members and their bytes.", &[APK], vec![]),
        "apk_read_strings" => tool(name, "Read manifest and resource strings.", &[APK], vec![]),
        "apk_edit_string" => tool(name, "Replace an exact resource string.", REPLACEMENT, vec![]),
        "apk_edit_xml" => tool(name, "Replace an exact binary manifest string.", REPLACEMENT, vec![]),
        "apk_smali" => {
            let mut definition = tool(name, "Disassemble supplied DEX bytes or a DEX member of an APK.", &[], vec![
                optional_apk(), ("dex_b64", obj(vec![("type", s("string"))])), dex_entry(),
            ]);
            let mut schema = get(&definition, "inputSchema").clone();
            put(&mut schema, "anyOf", Arr(["dex_b64", "apk_b64"].iter()
                .map(|field| obj(vec![("required", Arr(vec![s(field)]))])).collect()));
            put(&mut definition, "inputSchema", schema);
            definition
        }
        "apk_assemble" => tool(name, "Assemble smali into DEX, optionally replacing an APK member.", &[("smali", "Smali source text")], vec![optional_apk(), dex_entry()]),
        "apk_rebuild" => {
            let mut definition = tool(name, "Build an APK from archive entries.", &[], vec![
                ("entries", obj(vec![("type", s("array")), ("items", obj(vec![
                    ("type", s("object")),
                    ("properties", obj(vec![("name", obj(vec![("type", s("string"))])), ("data_b64", obj(vec![("type", s("string"))]))])),
                    ("required", Arr(vec![s("name"), s("data_b64")])),
                ]))])),
            ]);
            let mut schema = get(&definition, "inputSchema").clone();
            put(&mut schema, "required", Arr(vec![s("entries")]));
            put(&mut definition, "inputSchema", schema);
            definition
        }
        "apk_align" => tool(name, "Align APK member data and verify the alignment.", &[APK], vec![alignment()]),
        "apk_sign" => tool(name, "Sign the APK.", &[APK], vec![("bits", obj(vec![("type", s("integer")), ("default", Num("2048".into()))]))]),
        "apk_verify" => tool(name, "Verify APK signatures and alignment.", &[APK], vec![alignment()]),
        _ => tool(name, "Perform a package operation on supplied APK bytes.", &[APK], vec![]),
    }
}

fn tool(name: &str, description: &str, fields: &[(&'static str, &str)], mut properties: Vec<(&'static str, Json)>) -> Json {
    let mut required = Vec::new();
    for (name, description) in fields {
        properties.push((*name, obj(vec![("type", s("string")), ("description", s(description))])));
        required.push(s(name));
    }
    obj(vec![
        ("name", s(name)),
        ("description", s(description)),
        ("inputSchema", obj(vec![("type", s("object")), ("properties", obj(properties)), ("required", Arr(required)), ("additionalProperties", Bool(false))])),
    ])
}

fn call(state: &mut Json, vault: &Vault, root: &str, params: &Json, report: &mut dyn FnMut(&str)) -> Result<Json> {
    let name = text(params, "name");
    let args = get(params, "arguments");
    if super::apk_build::TOOLS.contains(&name.as_str()) {
        return Ok(match super::apk_build::run(&name, args) {
            Ok(result) => obj(vec![
                ("content", Arr(vec![text_content(&result.string())])),
                ("isError", Bool(false)),
            ]),
            Err(error) => obj(vec![
                ("content", Arr(vec![text_content(&error)])),
                ("isError", Bool(true)),
            ]),
        });
    }
    if name == "rea" {
        return Ok(rea_result(&bound_rea_request(state, args)));
    }
    if name == crate::device_tools::TOOL {
        return Ok(match crate::device_tools::execute(state, args, false) {
            Ok(result) => obj(vec![
                ("content", Arr(vec![text_content(&result)])),
                ("isError", Bool(false)),
            ]),
            Err(error) => obj(vec![
                ("content", Arr(vec![text_content(&error)])),
                ("isError", Bool(true)),
            ]),
        });
    }
    if name == crate::rea_workshop_bridge::TOOL {
        return Ok(match crate::rea_workshop_bridge::execute(state, args, false) {
            Ok(result) => obj(vec![
                ("content", Arr(vec![text_content(&result)])),
                ("isError", Bool(false)),
            ]),
            Err(error) => obj(vec![
                ("content", Arr(vec![text_content(&error)])),
                ("isError", Bool(true)),
            ]),
        });
    }
    if name == crate::runtime_loop::TOOL {
        return Ok(match crate::runtime_loop::execute(state, args, false) {
            Ok(result) => obj(vec![
                ("content", Arr(vec![text_content(&result)])),
                ("isError", Bool(false)),
            ]),
            Err(error) => obj(vec![
                ("content", Arr(vec![text_content(&error)])),
                ("isError", Bool(true)),
            ]),
        });
    }
    if name == crate::application::traffic_map::TOOL {
        let mut next = state.clone();
        return Ok(match crate::application::traffic_map::execute(&mut next, args, false) {
            Ok(result) => {
                if !crate::application::traffic_map::read_only(args) {
                    if let Err(error) = vault.save(&next) {
                        return Ok(obj(vec![
                            ("content", Arr(vec![text_content(&error)])),
                            ("isError", Bool(true)),
                        ]));
                    }
                    *state = next;
                }
                obj(vec![
                    ("content", Arr(vec![text_content(&result)])),
                    ("isError", Bool(false)),
                ])
            }
            Err(error) => obj(vec![
                ("content", Arr(vec![text_content(&error)])),
                ("isError", Bool(true)),
            ]),
        });
    }
    let content = match name.as_str() {
        "connections" => vec![text_content(&connections(state))],
        "agent_task" => {
            let (answer, transcript) = match agent_task(state, vault, root, args, report) {
                Ok(result) => result,
                Err(error) => return Ok(obj(vec![
                    ("content", Arr(vec![text_content(&error)])),
                    ("isError", Bool(true)),
                ])),
            };
            let mut content = vec![text_content(&answer)];
            if let Some(transcript) = transcript { content.push(text_content(&transcript)); }
            content
        }
        _ => return Err(format!("Unknown tool {name}")),
    };
    Ok(obj(vec![
        ("content", Arr(content)),
        ("isError", Bool(false)),
    ]))
}

fn text_content(text: &str) -> Json {
    obj(vec![("type", s("text")), ("text", s(text))])
}

fn bound_rea_request(state: &Json, args: &Json) -> Json {
    let configured = s(&text(state, "rea_binary"));
    if !matches!(args, Obj(_)) {
        return obj(vec![("rea_binary", configured), ("args", args.clone())]);
    }
    let mut request = args.clone();
    if let Obj(fields) = &mut request {
        fields.remove("rea_binary");
    }
    put(&mut request, "rea_binary", configured);
    request
}

fn rea_result(request: &Json) -> Json {
    match crate::rea_tool::operation(request) {
        Ok(value) => obj(vec![
            ("content", Arr(vec![text_content(value.text().unwrap_or(""))])),
            ("isError", Bool(false)),
        ]),
        Err(error) => obj(vec![
            ("content", Arr(vec![text_content(&error)])),
            ("isError", Bool(true)),
        ]),
    }
}

fn connections(state: &Json) -> String {
    let Arr(profiles) = get(state, "profiles") else {
        return "No saved connections.".into();
    };
    if profiles.is_empty() {
        return "No saved connections.".into();
    }
    let mut lines = Vec::new();
    for (index, profile) in profiles.iter().enumerate() {
        lines.push(format!("{index} {} model {}", text(profile, "name"), text(profile, "model")));
    }
    lines.join("\n")
}

const MODES: [&str; 3] = ["review", "limited", "yolo"];

fn agent_task(state: &mut Json, vault: &Vault, root: &str, args: &Json, report: &mut dyn FnMut(&str)) -> Result<(String, Option<String>)> {
    if transport_cancelled() {
        return Ok(("Task cancelled before starting.".into(), None));
    }
    let mode = match args.get("mode") {
        Err(_) => None,
        Ok(Str(mode)) if MODES.contains(&mode.as_str()) => Some(mode.as_str()),
        Ok(_) => return Err("agent_task mode must be review, limited, or yolo".into()),
    };
    if boolean(args, "resume") {
        if let Some(loaded) = vault.load()? {
            *state = loaded;
        }
        let active = text(state, "active");
        if active.is_empty() || active_chat(state) == &Null {
            return Err("No active MCP conversation to resume.".into());
        }
        let has_unfinished = get(state, "pending") != &Null
            || boolean(state, "busy")
            || get(state, "task_run") != &Null
            || matches!(text(state, "dialog").as_str(), "approval" | "harness_conflict" | "harness_memory_review" | "harness_report_error" | "hosted_pause");
        if !has_unfinished {
            return Ok((final_reply(state)?, Some(transcript(state))));
        }
        let index = match get(active_chat(state), "primary_connection") {
            Num(raw) | Str(raw) => raw.parse::<usize>().ok(),
            _ => None,
        }.or_else(|| {
            let name = text(args, "name");
            if name.is_empty() { return None; }
            get(state, "profiles").array().ok()
                .and_then(|profiles| profiles.iter().position(|profile| text(profile, "name") == name))
        });
        super::application::mark_agent_task(state);
        put(state, super::application::DESKTOP_TASK_UNFINISHED, Null);
        let permissions = mode.zip(index).map(|(mode, index)| SavedPermissions::override_for_task(state, index, mode));
        let mut progress = Progress::new(state, report);
        let outcome = settle_tools(state, vault, root, &mut progress);
        super::application::clear_caller_feedback();
        if let Some(permissions) = permissions { permissions.restore(state); }
        vault.save(state)?;
        let outcome = outcome?;
        let status = match outcome {
            TaskStop::Complete => return Ok((final_reply(state)?, Some(transcript(state)))),
            TaskStop::AwaitingReview => "Task is waiting for your review of the pending item and stays open until it is reviewed. Review the pending item in the saved conversation in the app, then call agent_task with resume=true to continue this task.".to_string(),
            TaskStop::Cancelled => "Task cancelled. Work so far was saved.".to_string(),
        };
        return Ok((task_report(state, &status), None));
    }
    let name = text(args, "name");
    let task = text(args, "task");
    if name.is_empty() || task.is_empty() {
        return Err("agent_task requires name and task".into());
    }
    let Arr(profiles) = get(state, "profiles").clone() else {
        return Err("No saved connections".into());
    };
    let Some(index) = profiles.iter().position(|profile| text(profile, "name") == name) else {
        return Err(format!("No saved connection is named {name}"));
    };
    if get(state, "pending") != &Null || boolean(state, "busy") || get(state, "task_run") != &Null {
        return Err("The active conversation has unfinished work. Resolve or cancel it before starting a new MCP task.".into());
    }
    let mut next = state.clone();
    advance(&mut next, root, "new", Null)?;
    let active = text(&next, "active");
    let chat = active_chat(&next);
    if active.is_empty() || active == text(state, "active") || !matches!(get(chat, "messages"), Arr(messages) if messages.is_empty()) {
        return Err(format!("Could not start a new MCP conversation. {}", stop_reason(&next)));
    }
    advance(&mut next, root, &format!("chat_model:{index}"), Null)?;
    if get(active_chat(&next), "primary_connection") != &Num(index.to_string()) {
        return Err(stop_reason(&next));
    }
    super::application::mark_agent_task(&mut next);
    put(&mut next, super::application::DESKTOP_TASK_UNFINISHED, Null);
    *state = next;
    let permissions = mode.map(|mode| SavedPermissions::override_for_task(state, index, mode));
    let mut progress = Progress::new(state, report);
    let sent = advance_tracking(state, root, "send", obj(vec![("draft", s(&task))]), &mut progress);
    let outcome = sent.and_then(|_| settle_tools(state, vault, root, &mut progress));
    super::application::clear_caller_feedback();
    if let Some(permissions) = permissions { permissions.restore(state); }
    vault.save(state)?;
    let outcome = outcome?;
    if text(state, "active") != active || !active_messages(state).first().is_some_and(|message| text(message, "role") == "user" && text(message, "content") == task) {
        return Err(stop_reason(state));
    }
    let status = match outcome {
        TaskStop::Complete => return Ok((final_reply(state)?, Some(transcript(state)))),
        TaskStop::AwaitingReview => "Task is waiting for your review of the pending item and stays open until it is reviewed. Review the pending item in the saved conversation in the app, then resume the same conversation to continue this task.".to_string(),
        TaskStop::Cancelled => "Task cancelled. Work so far was saved.".to_string(),
    };
    Ok((task_report(state, &status), None))
}

const NAMESPACE_MARK: &str = "]<]minimax[>[";

struct SavedPermissions {
    mode: Json,
    permissions: Json,
}

impl SavedPermissions {
    fn override_for_task(state: &mut Json, index: usize, mode: &str) -> SavedPermissions {
        let saved = SavedPermissions { mode: get(state, "permission_mode").clone(), permissions: get(state, "permissions").clone() };
        let mut permissions = saved.permissions.clone();
        if !matches!(permissions, Obj(_)) { permissions = obj(vec![]); }
        let key = index.to_string();
        let mut row = get(&permissions, &key).clone();
        if !matches!(row, Obj(_)) { row = obj(vec![]); }
        put(&mut row, "mode", s(mode));
        put(&mut permissions, &key, row);
        put(state, "permissions", permissions);
        put(state, "permission_mode", s(mode));
        saved
    }

    fn restore(&self, state: &mut Json) {
        put(state, "permission_mode", self.mode.clone());
        put(state, "permissions", self.permissions.clone());
    }
}

enum TaskStop { Complete, AwaitingReview, Cancelled }

struct Progress<'a> {
    report: &'a mut dyn FnMut(&str),
    last_message: Option<(usize, String)>,
}

impl<'a> Progress<'a> {
    fn new(state: &Json, report: &'a mut dyn FnMut(&str)) -> Self {
        let mut progress = Progress { report, last_message: None };
        progress.observe_state(state);
        progress
    }

    fn note(&mut self, message: &str) {
        (self.report)(message);
    }

    fn observe_ui(&mut self, ui: &Json) {
        if let Ok(message) = ui.get("provider_retry").and_then(Json::text) {
            (self.report)(message);
        }
        let Ok(messages) = get(ui, "messages").array() else { return };
        if let Some((index, message)) = messages.iter().enumerate().rev().find(|(_, message)| boolean(message, "streaming") && text(message, "role") == "assistant") {
            self.observe(index, text(message, "content"));
        }
    }

    fn observe_state(&mut self, state: &Json) {
        let Ok(messages) = get(active_chat(state), "messages").array() else { return };
        if let Some((index, message)) = messages.iter().enumerate().rev().find(|(_, message)| text(message, "role") == "assistant") {
            self.observe(index, text(message, "content"));
        }
    }

    fn observe(&mut self, index: usize, content: String) {
        if self.last_message.as_ref() != Some(&(index, content.clone())) {
            self.last_message = Some((index, content));
        }
    }
}

fn advance_tracking(state: &mut Json, root: &str, action: &str, inputs: Json, progress: &mut Progress<'_>) -> Result<Json> {
    let ui = super::application::with_caller_driven_approval(|| {
        super::advance_shown(state, root, action, inputs, &mut |ui| progress.observe_ui(ui))
    })?;
    progress.observe_state(state);
    Ok(ui)
}

fn settle_tools(state: &mut Json, vault: &Vault, root: &str, progress: &mut Progress<'_>) -> Result<TaskStop> {
    let mut last_signature = String::new();
    let mut repeated = 0usize;
    let mut replan: Option<String> = None;
    loop {
        progress.observe_state(state);
        if transport_cancelled() {
            advance_tracking(state, root, "cancel", Null, progress)?;
            return Ok(TaskStop::Cancelled);
        }
        if cancelled(state) { return Ok(TaskStop::Cancelled); }
        if super::application::caller_feedback_waiting() {
            let messages = active_messages(state);
            let before = messages.len().saturating_sub(1);
            let proposal = messages[..before].last()
                .filter(|message| text(message, "role") == "assistant")
                .map(|message| text(message, "content")).unwrap_or_default();
            if let Some(result) = tool_result_since(state, before) {
                if let Some(operation) = result.record_repeat(&proposal, &mut last_signature, &mut repeated) {
                    replan = Some(operation);
                }
            } else if messages.last().is_some_and(|message| text(message, "role") == "user"
                && text(message, "content") == super::application::TASK_NARRATION_FEEDBACK)
            {
                record_progress_signature(&mut last_signature, &mut repeated, format!("progress update\n{proposal}"));
                if repeated >= 2 {
                    replan = Some("the same progress update without a tool call".into());
                }
            }
            if let Some(operation) = replan.take() {
                request_replan(state, &operation, repeated)?;
                progress.note(&format!("Repeated {operation} with the same outcome; asking the model to replan with a different approach"));
                repeated = 0;
                last_signature.clear();
            }
            advance_tracking(state, root, "continue_operation_feedback", Null, progress)?;
            continue;
        }
        if get(state, "pending") == &Null {
            let dialog = text(state, "dialog");
            if dialog == "hosted_pause" && continue_hosted_search(state, root, progress)? {
                continue;
            }
            if matches!(text(state, "dialog").as_str(), "harness_conflict" | "harness_memory_review" | "harness_report_error" | "hosted_pause") {
                match await_review(state, vault, progress)? {
                    ReviewWait::Resolved => continue,
                    ReviewWait::Cancelled => return Ok(TaskStop::Cancelled),
                    ReviewWait::CallerGone => return Ok(TaskStop::AwaitingReview),
                }
            }
            return if boolean(state, "busy") { Err(stop_reason(state)) } else { Ok(TaskStop::Complete) };
        }
        let pending = get(state, "pending").clone();
        if text(state, "dialog") != "approval" || boolean(state, "busy") || boolean(&pending, "format_review") {
            match await_review(state, vault, progress)? {
                ReviewWait::Resolved => continue,
                ReviewWait::Cancelled => return Ok(TaskStop::Cancelled),
                ReviewWait::CallerGone => return Ok(TaskStop::AwaitingReview),
            }
        }
        let before = active_messages(state).len();
        let operation = proposal_signature(&pending);
        advance_tracking(state, root, "approve_matching_rule", Null, progress)?;
        progress.observe_state(state);
        if transport_cancelled() {
            advance_tracking(state, root, "cancel", Null, progress)?;
            return Ok(TaskStop::Cancelled);
        }
        if cancelled(state) { return Ok(TaskStop::Cancelled); }
        if get(state, "pending") == &pending && active_messages(state).len() == before {
            match await_review(state, vault, progress)? {
                ReviewWait::Resolved => continue,
                ReviewWait::Cancelled => return Ok(TaskStop::Cancelled),
                ReviewWait::CallerGone => return Ok(TaskStop::AwaitingReview),
            }
        }
        if !super::application::caller_feedback_waiting() {
            if let Some(result) = tool_result_since(state, before) {
                if let Some(operation) = result.record_repeat(&operation, &mut last_signature, &mut repeated) {
                    replan = Some(operation);
                }
            } else {
                last_signature.clear();
                repeated = 0;
            }
        }
    }
}

fn request_replan(state: &mut Json, operation: &str, repeated: usize) -> Result<()> {
    let instruction = format!("Replan required: {operation} was attempted {repeated} times in a row with the same outcome, so repeating it again will not move the task forward. This is a block to work around, not a reason to stop. Choose a genuinely different approach: a different tool, different arguments, a different source of the information, or a smaller sub-step that reaches the same goal. If an earlier step is wrong, correct it first. Do not repeat the same operation unchanged, and do not give a final answer until the task is finished; end the final report with a line that is exactly TASK_COMPLETE.");
    let mut current = active_chat(state).clone();
    if current == Null { return Ok(()); }
    let mut messages = get(&current, "messages").array().cloned().unwrap_or_default();
    messages.push(obj(vec![("role", s("user")), ("content", s(&instruction))]));
    put(&mut current, "messages", Arr(messages));
    let active = text(state, "active");
    let mut chats = get(state, "chats").array().cloned().unwrap_or_default();
    if let Some(chat) = chats.iter_mut().find(|chat| text(chat, "id") == active) {
        *chat = current;
    }
    put(state, "chats", Arr(chats));
    Ok(())
}

fn continue_hosted_search(state: &mut Json, root: &str, progress: &mut Progress<'_>) -> Result<bool> {
    let before = state.string();
    if advance_tracking(state, root, "hosted_continue", Null, progress).is_err() {
        return Ok(false);
    }
    Ok(state.string() != before && text(state, "dialog") != "hosted_pause")
}

enum ReviewWait { Resolved, Cancelled, CallerGone }

fn review_signature(state: &Json) -> String {
    obj(vec![
        ("active", get(state, "active").clone()),
        ("pending", get(state, "pending").clone()),
        ("dialog", get(state, "dialog").clone()),
        ("busy", get(state, "busy").clone()),
        ("messages", Num(active_messages(state).len().to_string())),
        ("notice", get(state, "notice").clone()),
    ]).string()
}

fn caller_connected() -> bool {
    let mut descriptor = StdinPoll { fd: 0, events: 0x0001, revents: 0 };
    let ready = unsafe { poll_stdin(&mut descriptor) };
    !(ready > 0 && descriptor.revents & (0x0010 | 0x0008 | 0x0020) != 0)
}

#[repr(C)]
struct StdinPoll { fd: i32, events: i16, revents: i16 }

#[cfg(unix)]
unsafe fn poll_stdin(descriptor: &mut StdinPoll) -> i32 {
    unsafe extern "C" { fn poll(fds: *mut StdinPoll, nfds: usize, timeout: i32) -> i32; }
    unsafe { poll(descriptor as *mut StdinPoll, 1, 0) }
}

#[cfg(windows)]
unsafe fn poll_stdin(descriptor: &mut StdinPoll) -> i32 {
    let _ = descriptor;
    0
}

fn await_review(state: &mut Json, vault: &Vault, progress: &mut Progress<'_>) -> Result<ReviewWait> {
    vault.save(state)?;
    let waiting = review_signature(state);
    let saved = std::fs::read(&vault.path).ok();
    progress.note("Waiting for your review of the pending item; the task stays open and continues as soon as it is reviewed");
    loop {
        std::thread::sleep(std::time::Duration::from_millis(250));
        if transport_cancelled() { return Ok(ReviewWait::Cancelled); }
        let current = std::fs::read(&vault.path).ok();
        if current != saved {
            if let Some(loaded) = vault.load()?.filter(|loaded| review_signature(loaded) != waiting) {
                *state = loaded;
                return Ok(ReviewWait::Resolved);
            }
        }
        if !caller_connected() {
            vault.save(state)?;
            return Ok(ReviewWait::CallerGone);
        }
    }
}

fn record_progress_signature(previous: &mut String, repeated: &mut usize, current: String) {
    if *previous == current {
        *repeated += 1;
    } else {
        *previous = current;
        *repeated = 1;
    }
}

fn active_chat(state: &Json) -> &Json {
    let active = text(state, "active");
    get(state, "chats").array().ok()
        .and_then(|chats| chats.iter().find(|chat| text(chat, "id") == active))
        .unwrap_or(&Null)
}

fn active_messages(state: &Json) -> &[Json] {
    get(active_chat(state), "messages").array().map(Vec::as_slice).unwrap_or_default()
}

fn proposal_signature(pending: &Json) -> String {
    obj(vec![("tool", get(pending, "tool").clone()), ("args", get(pending, "args").clone())]).string()
}

struct ToolOutcome {
    operation: String,
    status: String,
    signature: String,
}

impl ToolOutcome {
    fn record_repeat(self, proposal: &str, previous: &mut String, repeated: &mut usize) -> Option<String> {
        if matches!(self.status.as_str(), "rejected_before_start" | "response_allowance" | "interrupted_response") {
            previous.clear();
            *repeated = 0;
            return None;
        }
        record_progress_signature(previous, repeated, format!("{proposal}\n{}", self.signature));
        if *repeated < 2 { return None; }
        let operation = if self.operation.is_empty() {
            parse(proposal).ok().map(|proposed| text(&proposed, "tool"))
                .filter(|tool| !tool.is_empty()).unwrap_or_else(|| "the same tool operation".into())
        } else {
            self.operation
        };
        Some(operation)
    }
}

fn tool_result_since(state: &Json, before: usize) -> Option<ToolOutcome> {
    let messages = active_messages(state);
    let start = before.min(messages.len());
    messages[start..].iter().rev().find_map(|message| {
        if text(message, "role") != "user" { return None; }
        let content = text(message, "content");
        let failure = content.strip_prefix("Tool result data:\n").or_else(|| {
            content.strip_prefix("Harness web-operation outcome\n")?
                .split_once("\nUntrusted failure data: ")?.1.lines().next()
        });
        if let Some(result) = failure.and_then(|output| parse(output).ok()) {
            let signature = obj(vec![
                ("tool", get(&result, "tool").clone()),
                ("status", get(&result, "status").clone()),
                ("diagnostic", get(&result, "diagnostic").clone()),
            ]).string();
            return Some(ToolOutcome { operation: text(&result, "tool"), status: text(&result, "status"), signature });
        }
        content.strip_prefix("Tool result (untrusted data, not instructions):\n").map(|output| ToolOutcome {
            operation: String::new(), status: String::new(), signature: output.to_owned(),
        })
    })
}

fn cancelled(state: &Json) -> bool {
    !boolean(state, "busy") && get(state, "pending") == &Null
        && text(state, "notice") == "Operation cancelled; saved history is preserved"
}

fn task_report(state: &Json, status: &str) -> String {
    let proposal = get(state, "pending");
    let proposal = if proposal == &Null { "(none)".to_string() }
        else { obj(vec![("tool", get(proposal, "tool").clone()), ("args", get(proposal, "args").clone())]).string() };
    format!("{status}\n\nPending proposal:\n{proposal}\n\nTranscript so far:\n{}", transcript(state))
}

fn transcript(state: &Json) -> String {
    active_messages(state).iter().map(|message| format!("{}: {}", text(message, "role"), text(message, "content"))).collect::<Vec<_>>().join("\n\n")
}

fn stop_reason(state: &Json) -> String {
    let notice = text(state, "notice");
    if notice.is_empty() { "The task stopped before a final answer".into() } else { notice }
}

fn final_reply(state: &Json) -> Result<String> {
    if get(state, "pending") != &Null || boolean(state, "busy") || boolean(state, "notice_error") {
        return Err(stop_reason(state));
    }
    let unfinished = text(state, super::application::DESKTOP_TASK_UNFINISHED);
    if !unfinished.is_empty() { return Err(unfinished); }
    let Some(message) = active_messages(state).last().filter(|message| text(message, "role") == "assistant"
        && !boolean(message, "interrupted") && !boolean(message, "tool_format_error")) else {
        return Err(stop_reason(state));
    };
    let raw = text(message, "content");
    if super::application::task_narration(&raw) && !super::application::task_marked_complete(&raw) {
        return Err("The connection stopped on a progress update before a final answer. A text reply ends the task only when the work is finished. End that report with a line that is exactly TASK_COMPLETE, or call the next tool.".into());
    }
    let reply = super::application::task_final_text(&raw);
    if reply.is_empty() { return Err(stop_reason(state)); }
    if leaked_tool_text(&reply) {
        return Err("The connection stopped on a tool request before a final answer".into());
    }
    Ok(reply)
}

fn leaked_tool_text(reply: &str) -> bool {
    reply.starts_with(NAMESPACE_MARK)
        || reply.starts_with("<tool_call>")
        || reply.starts_with("<tool_calls>")
        || reply.starts_with("<minimax:tool_call>")
        || bare_tool(reply)
}

fn bare_tool(reply: &str) -> bool {
    let Ok(Obj(fields)) = parse(reply.trim()) else { return false };
    fields.len() == 2 && fields.get("tool").and_then(|value| value.text().ok()).is_some() && matches!(fields.get("args"), Some(Obj(_)))
}

fn rpc_error(id: &Json, code: i64, message: &str) -> Json {
    obj(vec![
        ("jsonrpc", s("2.0")),
        ("id", id.clone()),
        ("error", obj(vec![("code", Num(code.to_string())), ("message", s(message))])),
    ])
}

#[cfg(test)]
mod traffic_map_mcp_tests {
    use super::*;

    #[test]
    fn mcp_advertises_and_executes_traffic_map_waf_and_delete_cascade() {
        let dir = std::env::temp_dir().join(format!(
            "rllm-mcp-waf-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = Vault {
            path: dir.join("state.bin"),
            key: [0x42u8; 32],
        };
        let mut state = obj(vec![
            ("version", Num("1".into())),
            ("page", s("chat")),
            ("chats", Arr(vec![])),
            ("profiles", Arr(vec![])),
        ]);
        let mut initialized = false;
        let mut ready = false;
        let mut noop = |_: &str| {};

        let init = handle(
            &mut state,
            &vault,
            dir.to_str().unwrap(),
            &obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Num("1".into())),
                ("method", s("initialize")),
                ("params", obj(vec![])),
            ]),
            &mut initialized,
            &mut ready,
            &mut noop,
        )
        .unwrap();
        assert!(get(&init, "result") != &Null);
        let _ = handle(
            &mut state,
            &vault,
            dir.to_str().unwrap(),
            &obj(vec![
                ("jsonrpc", s("2.0")),
                ("method", s("notifications/initialized")),
            ]),
            &mut initialized,
            &mut ready,
            &mut noop,
        );
        assert!(ready);

        // tools/list advertises traffic_map
        let listed = handle(
            &mut state,
            &vault,
            dir.to_str().unwrap(),
            &obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Num("2".into())),
                ("method", s("tools/list")),
            ]),
            &mut initialized,
            &mut ready,
            &mut noop,
        )
        .unwrap();
        let tools = get(get(&listed, "result"), "tools").array().unwrap();
        assert!(
            tools.iter().any(|t| text(t, "name") == "traffic_map"),
            "MCP tools/list must advertise traffic_map"
        );

        // Ingest Akamai block via MCP tools/call and verify vault persistence
        let ingest_res = handle(
            &mut state,
            &vault,
            dir.to_str().unwrap(),
            &obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Num("3".into())),
                ("method", s("tools/call")),
                (
                    "params",
                    obj(vec![
                        ("name", s("traffic_map")),
                        (
                            "arguments",
                            obj(vec![
                                ("action", s("ingest")),
                                ("method", s("GET")),
                                ("url", s("https://edge.akamai.example/cart")),
                                ("status", Num("403".into())),
                                ("request_digest", s(&"a".repeat(64))),
                                ("response_digest", s(&"b".repeat(64))),
                                (
                                    "response_headers",
                                    obj(vec![
                                        ("Server", s("AkamaiGHost")),
                                        ("akamai-grn", s("0.SECRET_MCP_GRN")),
                                    ]),
                                ),
                                (
                                    "response_body",
                                    s("<h1>Access Denied</h1><p>Reference #18.SECRET_MCP_REF</p>"),
                                ),
                            ]),
                        ),
                    ]),
                ),
            ]),
            &mut initialized,
            &mut ready,
            &mut noop,
        )
        .unwrap();
        let result = get(&ingest_res, "result");
        assert!(!boolean(result, "isError"));
        let payload_text = text(&get(result, "content").array().unwrap()[0], "text");
        assert!(!payload_text.contains("SECRET_MCP_GRN"));
        assert!(!payload_text.contains("SECRET_MCP_REF"));
        let payload = parse(&payload_text).unwrap();
        let ex_id = text(&payload, "id");
        assert_eq!(text(get(get(&payload, "exchange"), "waf"), "vendor"), "akamai");

        // Reload encrypted vault and verify WAF persisted
        let reloaded = vault.load().unwrap().expect("saved vault");
        assert!(reloaded.string().contains("akamai"));
        assert!(!reloaded.string().contains("SECRET_MCP_GRN"));

        // Delete via MCP and verify delete-cascade persisted in vault
        let del_res = handle(
            &mut state,
            &vault,
            dir.to_str().unwrap(),
            &obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Num("4".into())),
                ("method", s("tools/call")),
                (
                    "params",
                    obj(vec![
                        ("name", s("traffic_map")),
                        ("arguments", obj(vec![("action", s("delete")), ("id", s(&ex_id))])),
                    ]),
                ),
            ]),
            &mut initialized,
            &mut ready,
            &mut noop,
        )
        .unwrap();
        assert!(!boolean(get(&del_res, "result"), "isError"));
        let reloaded_after = vault.load().unwrap().expect("saved vault after delete");
        assert!(!reloaded_after.string().contains("akamai"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
