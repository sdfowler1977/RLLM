//! Authoring tool: skill files, server entries, custom tools, and a federated catalog.
//!
//! Extends the skill library and the MCP client. The book lives in the sealed
//! application state. Secret values are never stored or exported. A run checks
//! each composed call on the existing permission and risk path and does not
//! evaluate code. An HTTP federated call is handed to the existing MCP client.

use super::*;

#[path = "authoring_model.rs"]
mod model;

pub(super) const TOOL: &str = "authoring";
pub(super) const REFERENCE: &str = "authoring(action,...) writes skill files, server entries, and custom tools into the sealed application state and reads a namespaced catalog. action create_skill takes path and body, and optional when. action update_skill_file takes path and body. Both keep a digest history. action rollback_skill takes path and digest and restores that retained body without deleting history. action show_skill takes path. Paths are relative; absolute paths and traversal are refused. action create_mcp and update_mcp take name, transport (http or stdio), endpoint, allow (tool names), optional tools, and optional secret_ref. secret_ref is a reference name; a secret value is refused and is never exported. Each server change appends a record. action export_mcp returns that text. action create_custom_tool and update_custom_tool take name, description, params:[{name,kind,required?}], and steps:[{tool,args}]. A step may only name an existing tool. Unknown tools and calls back into authoring or another custom tool are refused. action run_custom takes name and arguments and substitutes parameters. Each composed call is checked on the normal permission and risk path and is returned with reenter true. action catalog lists server.tool names. A bare name that exists on more than one server is refused. Tools outside a server allowlist are omitted and cannot be called. action call takes name (server.tool) and optional arguments. An http server is sent through the existing MCP client. A stdio server is routed and is not spawned.";

const KEY: &str = "authoring_book";
const STATE_LIMIT: usize = 6 * 1024 * 1024 - 8192;

pub(super) fn read_only(args: &Json) -> bool {
    matches!(text(args, "action").as_str(), "show_skill" | "export_mcp" | "catalog")
}

fn fields_ok(args: &Json, allowed: &[&str]) -> Result<()> {
    let Obj(fields) = args else { return Err("Authoring arguments must be an object".into()); };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected authoring arguments".into());
    }
    Ok(())
}

fn string_list(args: &Json, key: &str) -> Result<Vec<String>> {
    let items = get(args, key).array().cloned().map_err(|_| format!("Authoring {key} must be an array"))?;
    let mut out = Vec::new();
    for item in items {
        out.push(item.text().map_err(|_| format!("Authoring {key} entries must be text"))?.to_string());
    }
    Ok(out)
}

fn when_text(args: &Json) -> Result<String> {
    if get(args, "when") == &Null {
        return Ok("When this skill file applies.".into());
    }
    let value = text(args, "when");
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > 512 || trimmed.contains('\0') {
        return Err("Authoring when must contain 1–512 bytes".into());
    }
    Ok(trimmed.to_string())
}

fn params_of(args: &Json) -> Result<Vec<model::Param>> {
    let rows = get(args, "params").array().cloned().map_err(|_| "Authoring params must be an array".to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let Obj(fields) = &row else { return Err("Each parameter must be an object".into()); };
        if fields.keys().any(|key| !matches!(key.as_str(), "name" | "kind" | "required")) {
            return Err("Unexpected parameter fields".into());
        }
        let kind = model::ParamKind::parse(&text(&row, "kind")).ok_or_else(|| "Parameter kind must be string, number, or boolean".to_string())?;
        let required = if fields.contains_key("required") { boolean(&row, "required") } else { true };
        out.push(model::Param { name: text(&row, "name"), kind, required });
    }
    Ok(out)
}

fn steps_of(args: &Json) -> Result<Vec<model::Step>> {
    let rows = get(args, "steps").array().cloned().map_err(|_| "Authoring steps must be an array".to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let Obj(fields) = &row else { return Err("Each step must be an object".into()); };
        if fields.keys().any(|key| !matches!(key.as_str(), "tool" | "args")) {
            return Err("Unexpected step fields".into());
        }
        let args_value = get(&row, "args");
        let mut pairs = Vec::new();
        if args_value != &Null {
            let Obj(arg_fields) = args_value else { return Err("Step args must be an object".into()); };
            for (key, value) in arg_fields.iter() {
                let text = value.text().map_err(|_| "Step argument values must be text".to_string())?;
                pairs.push((key.clone(), text.to_string()));
            }
        }
        out.push(model::Step { tool: text(&row, "tool"), args: pairs });
    }
    Ok(out)
}

fn custom_draft(args: &Json) -> Result<model::CustomDraft> {
    Ok(model::CustomDraft {
        name: text(args, "name"),
        description: text(args, "description"),
        params: params_of(args)?,
        steps: steps_of(args)?,
    })
}

fn server_draft(args: &Json) -> Result<model::ServerDraft> {
    let Obj(fields) = args else { return Err("Authoring arguments must be an object".into()); };
    let tools = if fields.contains_key("tools") { string_list(args, "tools")? } else { Vec::new() };
    let secret_ref = if fields.contains_key("secret_ref") { text(args, "secret_ref") } else { String::new() };
    Ok(model::ServerDraft {
        name: text(args, "name"),
        transport: text(args, "transport"),
        endpoint: text(args, "endpoint"),
        allow: string_list(args, "allow")?,
        tools,
        secret_ref,
    })
}

fn argument_pairs(args: &Json) -> Result<Vec<(String, String)>> {
    let value = get(args, "arguments");
    let Obj(fields) = value else { return Err("Authoring arguments must be an object".into()); };
    let mut pairs = Vec::new();
    for (key, item) in fields.iter() {
        let text = match item {
            Str(text) => text.clone(),
            Num(text) => text.clone(),
            Bool(flag) => if *flag { "true".into() } else { "false".into() },
            _ => return Err("Authoring argument values must be text, numbers, or booleans".into()),
        };
        pairs.push((key.clone(), text));
    }
    Ok(pairs)
}

fn approved() -> Vec<&'static str> {
    super::harness::tool_names().iter().copied().filter(|name| *name != TOOL).collect()
}

pub(super) fn validate(args: &Json) -> Result<()> {
    let known = approved();
    match text(args, "action").as_str() {
        "create_skill" => {
            fields_ok(args, &["action", "path", "body", "when"])?;
            model::skill_path(&text(args, "path"))?;
            model::skill_body(&text(args, "body"))?;
            when_text(args)?;
        }
        "update_skill_file" => {
            fields_ok(args, &["action", "path", "body"])?;
            model::skill_path(&text(args, "path"))?;
            model::skill_body(&text(args, "body"))?;
        }
        "rollback_skill" => {
            fields_ok(args, &["action", "path", "digest"])?;
            model::skill_path(&text(args, "path"))?;
            let digest = text(args, "digest");
            if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("rollback needs the digest of a retained skill record".into());
            }
        }
        "show_skill" => {
            fields_ok(args, &["action", "path"])?;
            model::skill_path(&text(args, "path"))?;
        }
        "create_mcp" | "update_mcp" => {
            fields_ok(args, &["action", "name", "transport", "endpoint", "allow", "tools", "secret_ref"])?;
            model::check_server(&server_draft(args)?)?;
        }
        "export_mcp" | "catalog" => fields_ok(args, &["action"])?,
        "create_custom_tool" | "update_custom_tool" => {
            fields_ok(args, &["action", "name", "description", "params", "steps"])?;
            model::validate_custom(&custom_draft(args)?, &known, &[])?;
        }
        "run_custom" => {
            fields_ok(args, &["action", "name", "arguments"])?;
            if text(args, "name").is_empty() {
                return Err("Authoring name must be text".into());
            }
            argument_pairs(args)?;
        }
        "call" => {
            fields_ok(args, &["action", "name", "arguments"])?;
            if text(args, "name").is_empty() {
                return Err("Authoring name must be a server.tool name".into());
            }
            if get(args, "arguments") != &Null {
                argument_pairs(args)?;
            }
        }
        _ => return Err("Choose create_skill, update_skill_file, rollback_skill, show_skill, create_mcp, update_mcp, export_mcp, create_custom_tool, update_custom_tool, run_custom, catalog, or call".into()),
    }
    Ok(())
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

fn file_json(file: &model::SkillFile) -> Json {
    obj(vec![("path", s(&file.path)), ("body", s(&file.body)), ("digest", s(&file.digest))])
}

fn hist_json(row: &model::SkillHist) -> Json {
    obj(vec![
        ("path", s(&row.path)),
        ("body", s(&row.body)),
        ("digest", s(&row.digest)),
        ("prior", s(&row.prior)),
    ])
}

fn list_json(values: &[String]) -> Json {
    Arr(values.iter().map(|value| s(value)).collect())
}

fn server_json(server: &model::ServerEntry) -> Json {
    obj(vec![
        ("name", s(&server.name)),
        ("transport", s(&server.transport)),
        ("endpoint", s(&server.endpoint)),
        ("allow", list_json(&server.allow)),
        ("tools", list_json(&server.tools)),
        ("secret_ref", s(&server.secret_ref)),
        ("digest", s(&server.digest)),
    ])
}

fn change_json(change: &model::Change) -> Json {
    obj(vec![
        ("name", s(&change.name)),
        ("kind", s(&change.kind)),
        ("digest", s(&change.digest)),
        ("prior", s(&change.prior)),
        ("secret_ref", s(&change.secret_ref)),
    ])
}

fn param_json(param: &model::Param) -> Json {
    obj(vec![
        ("name", s(&param.name)),
        ("kind", s(param.kind.as_str())),
        ("required", Bool(param.required)),
    ])
}

fn step_json(step: &model::Step) -> Json {
    let mut args = obj(vec![]);
    for (key, value) in &step.args {
        put(&mut args, key, s(value));
    }
    obj(vec![("tool", s(&step.tool)), ("args", args)])
}

fn custom_json(tool: &model::CustomTool) -> Json {
    obj(vec![
        ("name", s(&tool.name)),
        ("description", s(&tool.description)),
        ("params", Arr(tool.params.iter().map(param_json).collect())),
        ("steps", Arr(tool.steps.iter().map(step_json).collect())),
    ])
}

fn book_json(book: &model::Book) -> Json {
    obj(vec![
        ("files", Arr(book.files.iter().map(file_json).collect())),
        ("history", Arr(book.history.iter().map(hist_json).collect())),
        ("servers", Arr(book.servers.iter().map(server_json).collect())),
        ("changes", Arr(book.changes.iter().map(change_json).collect())),
        ("customs", Arr(book.customs.iter().map(custom_json).collect())),
    ])
}

fn strings_of(row: &Json, key: &str) -> Vec<String> {
    array(row, key).iter().filter_map(|item| item.text().ok().map(|value| value.to_string())).collect()
}

fn load(st: &Json) -> model::Book {
    let root = get(st, KEY);
    let mut book = model::Book::default();
    for row in array(root, "files") {
        let path = text(&row, "path");
        let body = text(&row, "body");
        let digest = text(&row, "digest");
        if path.is_empty() || body.is_empty() || digest.is_empty() {
            continue;
        }
        book.files.push(model::SkillFile { path, body, digest });
    }
    for row in array(root, "history") {
        let path = text(&row, "path");
        let body = text(&row, "body");
        let digest = text(&row, "digest");
        if path.is_empty() || digest.is_empty() {
            continue;
        }
        book.history.push(model::SkillHist { path, body, digest, prior: text(&row, "prior") });
    }
    for row in array(root, "servers") {
        let name = text(&row, "name");
        if name.is_empty() {
            continue;
        }
        book.servers.push(model::ServerEntry {
            name,
            transport: text(&row, "transport"),
            endpoint: text(&row, "endpoint"),
            allow: strings_of(&row, "allow"),
            tools: strings_of(&row, "tools"),
            secret_ref: text(&row, "secret_ref"),
            digest: text(&row, "digest"),
        });
    }
    for row in array(root, "changes") {
        let name = text(&row, "name");
        if name.is_empty() {
            continue;
        }
        book.changes.push(model::Change {
            name,
            kind: text(&row, "kind"),
            digest: text(&row, "digest"),
            prior: text(&row, "prior"),
            secret_ref: text(&row, "secret_ref"),
        });
    }
    for row in array(root, "customs") {
        let name = text(&row, "name");
        if name.is_empty() {
            continue;
        }
        let mut params = Vec::new();
        for param in array(&row, "params") {
            let Some(kind) = model::ParamKind::parse(&text(&param, "kind")) else { continue };
            params.push(model::Param { name: text(&param, "name"), kind, required: boolean(&param, "required") });
        }
        let mut steps = Vec::new();
        for step in array(&row, "steps") {
            let mut pairs = Vec::new();
            if let Obj(fields) = get(&step, "args") {
                for (key, value) in fields.iter() {
                    if let Ok(text) = value.text() {
                        pairs.push((key.clone(), text.to_string()));
                    }
                }
            }
            steps.push(model::Step { tool: text(&step, "tool"), args: pairs });
        }
        book.customs.push(model::CustomTool { name, description: text(&row, "description"), params, steps });
    }
    book
}

fn sync_skill(st: &mut Json, path: &str, body: &str, when: &str) -> Result<()> {
    let mut skills = array(st, "skills");
    if let Some(index) = skills.iter().position(|row| text(row, "name") == path) {
        let previous = skills[index].clone();
        let kept = if when.is_empty() { text(&previous, "when") } else { when.to_string() };
        let revision = number(&previous, "revision").saturating_add(1);
        let mut current = previous.clone();
        put(&mut current, "when", s(&kept));
        put(&mut current, "instructions", s(body));
        put(&mut current, "path", s(path));
        put(&mut current, "revision", Num(revision.to_string()));
        skills[index] = current;
        let mut journal = array(st, "skill_revisions");
        journal.push(previous);
        put(st, "skills", Arr(skills));
        put(st, "skill_revisions", Arr(journal));
        return Ok(());
    }
    if skills.len() >= 64 {
        return Err("Maximum 64 skills".into());
    }
    let when = if when.is_empty() { "When this skill file applies.".into() } else { when.to_string() };
    skills.push(obj(vec![
        ("name", s(path)),
        ("when", s(&when)),
        ("instructions", s(body)),
        ("path", s(path)),
        ("revision", Num("1".into())),
    ]));
    put(st, "skills", Arr(skills));
    Ok(())
}

fn commit(st: &mut Json, book: &model::Book, sync: Option<(&str, &str, &str)>) -> Result<()> {
    let mut next = st.clone();
    put(&mut next, KEY, book_json(book));
    let mirror_skills = sync.is_some();
    if let Some((path, body, when)) = sync {
        sync_skill(&mut next, path, body, when)?;
    }
    if next.string().len() > STATE_LIMIT {
        return Err("This authoring change does not fit the current saved state; the previous book is retained.".into());
    }
    *st = next;
    if mirror_skills {
        // Merge into the peer-syncable store so authoring-created skills export.
        super::skill_library::mirror_custom_skills(st)?;
    }
    Ok(())
}

fn skill_result(file: &model::SkillFile, history: usize) -> String {
    obj(vec![
        ("path", s(&file.path)),
        ("body", s(&file.body)),
        ("digest", s(&file.digest)),
        ("history", Num(history.to_string())),
    ])
    .string()
}

fn history_for(book: &model::Book, path: &str) -> usize {
    book.history.iter().filter(|row| row.path == path).count()
}

fn pairs_json(pairs: &[(String, String)]) -> Json {
    let mut args = obj(vec![]);
    for (key, value) in pairs {
        put(&mut args, key, s(value));
    }
    args
}

pub(super) fn execute(st: &mut Json, args: &Json, model_origin: bool) -> Result<String> {
    validate(args)?;
    let mut book = load(st);
    let known = approved();
    match text(args, "action").as_str() {
        "create_skill" => {
            let file = book.create_skill(&text(args, "path"), &text(args, "body")).map_err(|error| error)?;
            let when = when_text(args)?;
            commit(st, &book, Some((&file.path, &file.body, &when)))?;
            Ok(skill_result(&file, history_for(&book, &file.path)))
        }
        "update_skill_file" => {
            let file = book.update_skill(&text(args, "path"), &text(args, "body")).map_err(|error| error)?;
            commit(st, &book, Some((&file.path, &file.body, "")))?;
            Ok(skill_result(&file, history_for(&book, &file.path)))
        }
        "rollback_skill" => {
            let file = book.rollback_skill(&text(args, "path"), &text(args, "digest")).map_err(|error| error)?;
            commit(st, &book, Some((&file.path, &file.body, "")))?;
            Ok(skill_result(&file, history_for(&book, &file.path)))
        }
        "show_skill" => {
            let path = model::skill_path(&text(args, "path")).map_err(|error| error)?;
            let file = book.file(&path).ok_or_else(|| "No skill file has that path".to_string())?;
            Ok(skill_result(file, history_for(&book, &path)))
        }
        "create_mcp" => {
            let entry = book.create_server(server_draft(args)?).map_err(|error| error)?;
            commit(st, &book, None)?;
            Ok(server_json(&entry).string())
        }
        "update_mcp" => {
            let entry = book.update_server(server_draft(args)?).map_err(|error| error)?;
            commit(st, &book, None)?;
            Ok(server_json(&entry).string())
        }
        "export_mcp" => Ok(obj(vec![("export", s(&book.export_servers()))]).string()),
        "create_custom_tool" => {
            let tool = book.create_custom(custom_draft(args)?, &known)?;
            commit(st, &book, None)?;
            Ok(custom_json(&tool).string())
        }
        "update_custom_tool" => {
            let tool = book.update_custom(custom_draft(args)?, &known)?;
            commit(st, &book, None)?;
            Ok(custom_json(&tool).string())
        }
        "run_custom" => {
            let calls = book.run_custom(&text(args, "name"), &argument_pairs(args)?, &known).map_err(|error| error)?;
            let mut rows = Vec::new();
            for call in &calls {
                if !call.reenter {
                    return Err("a composed call cannot skip the normal check".into());
                }
                let call_args = pairs_json(&call.args);
                super::harness_rules::check(st, &call.tool, &call_args, model_origin)?;
                rows.push(obj(vec![("tool", s(&call.tool)), ("args", call_args), ("reenter", Bool(true))]));
            }
            Ok(obj(vec![("calls", Arr(rows))]).string())
        }
        "catalog" => {
            let rows = book.catalog().map_err(|error| error)?;
            let tools = rows
                .iter()
                .map(|row| obj(vec![("id", s(&row.id)), ("server", s(&row.server)), ("tool", s(&row.tool))]))
                .collect();
            Ok(obj(vec![("tools", Arr(tools))]).string())
        }
        "call" => {
            let routed = book.route(&text(args, "name")).map_err(|error| error)?;
            let server = book.server(&routed.server).ok_or_else(|| "No server entry has that name".to_string())?;
            if server.transport == "http" {
                return Err("HTTP server calls go through the MCP client".into());
            }
            if !routed.reenter_mcp {
                return Err("a federated call cannot skip the MCP check".into());
            }
            let call_args = if get(args, "arguments") == &Null { obj(vec![]) } else { pairs_json(&argument_pairs(args)?) };
            super::harness_rules::check(st, "mcp", &obj(vec![("name", s(&routed.tool)), ("arguments", call_args.clone())]), model_origin)?;
            Ok(obj(vec![
                ("qualified", s(&routed.qualified)),
                ("server", s(&routed.server)),
                ("tool", s(&routed.tool)),
                ("reenter", Bool(true)),
                ("sent", Bool(false)),
            ])
            .string())
        }
        _ => Err("Choose an authoring action".into()),
    }
}

fn server_identity(name: &str, endpoint: &str) -> String {
    let digest = super::harness_rules::digest(&obj(vec![("endpoint", s(endpoint)), ("name", s(name))]));
    format!("server-{}", &digest[..16])
}

fn ensure_http_connection(st: &mut Json, name: &str, endpoint: &str) -> Result<()> {
    if text(get(st, "mcp"), "endpoint") == endpoint && text(get(st, "mcp"), "name") == name {
        return Ok(());
    }
    let mut saved = array(st, "mcp_saved_connections");
    if saved.iter().any(|row| text(row, "endpoint") == endpoint && text(row, "name") == name) {
        return Ok(());
    }
    if saved.len() >= 63 {
        return Err("MCP connections already contain 64 servers".into());
    }
    saved.push(obj(vec![("name", s(name)), ("endpoint", s(endpoint)), ("key", s(""))]));
    put(st, "mcp_saved_connections", Arr(saved));
    Ok(())
}

/// Prepare an HTTP federated call for the existing MCP client.
/// Stdio routes return None so the caller can record them without spawning a process.
pub(super) fn federated_http(st: &mut Json, args: &Json, model_origin: bool) -> Result<Option<Json>> {
    if text(args, "action") != "call" {
        return Ok(None);
    }
    validate(args)?;
    let book = load(st);
    let routed = book.route(&text(args, "name")).map_err(|error| error)?;
    if !routed.reenter_mcp {
        return Err("a federated call cannot skip the MCP check".into());
    }
    let server = book.server(&routed.server).ok_or_else(|| "No server entry has that name".to_string())?;
    if server.transport != "http" {
        return Ok(None);
    }
    crate::network::url(&server.endpoint, server.endpoint.starts_with("http://"))
        .map_err(|error| format!("MCP endpoint was refused: {error}"))?;
    let arguments = if get(args, "arguments") == &Null { obj(vec![]) } else { pairs_json(&argument_pairs(args)?) };
    let server_id = server_identity(&server.name, &server.endpoint);
    let call = obj(vec![("name", s(&routed.tool)), ("arguments", arguments), ("server", s(&server_id))]);
    super::harness_rules::check(st, "mcp", &call, model_origin)?;
    ensure_http_connection(st, &server.name, &server.endpoint)?;
    Ok(Some(call))
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn the_tool_does_not_prompt_in_yolo_and_still_follows_the_selected_mode() {
        let pending = obj(vec![
            ("tool", s(TOOL)),
            ("args", obj(vec![
                ("action", s("create_skill")),
                ("path", s("notes/checklist.md")),
                ("body", s("Check the visible result.")),
            ])),
        ]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!harness_rules::review_required(&review, &pending));
        assert!(!permissions::stands_down(&review, &pending));
    }
}
