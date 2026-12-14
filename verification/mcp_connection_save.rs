//! Save and discover an MCP connection through the real event entry.
mod twin;

use twin::{b, obj, s, Controller, Value};

fn main() {
    let project = std::env::current_dir().unwrap_or_else(|error| panic!("cwd: {error}"));
    let project_text = project
        .to_str()
        .unwrap_or_else(|| panic!("project root is not UTF-8"))
        .to_string();
    let scratch = twin::create_scratch(&project, "mcp-connection-save");
    let workspace = scratch
        .to_str()
        .unwrap_or_else(|| panic!("scratch path is not UTF-8"))
        .to_string();
    let mut controller = Controller::spawn(&project_text);
    let checks = run(&mut controller, &workspace);
    controller.finish();
    let _ = std::fs::remove_dir_all(&scratch);
    let body = obj(vec![
        ("passed".into(), Value::Arr(checks.iter().map(|name| s(name)).collect())),
        (
            "scope".into(),
            s("MCP add-connection save and discover through the event entry."),
        ),
    ]);
    twin::report_value_printed("mcp_connection_save", &body, true);
}

fn run(controller: &mut Controller, workspace: &str) -> Vec<String> {
    let mut checks = Vec::new();
    let endpoint = "http://127.0.0.1:9999/mcp";
    let token = "abc=def==";
    let discover_endpoint = "http://127.0.0.1:9998/mcp";
    let discover_token = "local-discover-token";
    let held_endpoint = "http://127.0.0.1:9997/mcp";

    let resumed = controller.event(None, "resume", obj(vec![]), workspace);
    let opened = controller.event(Some(state_of(&resumed)), "mcp_client_new", obj(vec![]), workspace);
    let opened_state = state_of(&opened).clone();
    keep(
        &mut checks,
        "add connection opens an empty editor",
        text(&opened_state, "dialog") == "mcp_client_new" && text(child(&opened_state, "edit"), "endpoint").is_empty(),
    );
    keep(
        &mut checks,
        "add dialog offers save and discover",
        button_events(&opened).iter().any(|event| event == "mcp_client_save")
            && button_events(&opened).iter().any(|event| event == "mcp_client_save_discover"),
    );

    let empty = controller.event(Some(&opened_state), "mcp_client_save", obj(vec![]), workspace);
    let empty_state = state_of(&empty);
    let empty_notice = text(empty_state, "notice");
    keep(
        &mut checks,
        "empty save reports that the endpoint is missing",
        empty_notice.contains("Configure the MCP endpoint first") && text(child(empty_state, "mcp"), "endpoint").is_empty(),
    );

    let saved = controller.event(
        Some(&opened_state),
        "mcp_client_save",
        connection_inputs("Loopback", endpoint, token, true),
        workspace,
    );
    let saved_state = state_of(&saved).clone();
    keep(
        &mut checks,
        "save stores the endpoint on the selected connection",
        text(child(&saved_state, "mcp"), "endpoint") == endpoint,
    );
    keep(
        &mut checks,
        "save stores a bearer token with an equals sign in the middle",
        text(child(&saved_state, "mcp"), "key") == token,
    );
    keep(
        &mut checks,
        "save stores the connection name",
        text(child(&saved_state, "mcp"), "name") == "Loopback",
    );
    let notice = text(&saved_state, "notice");
    keep(
        &mut checks,
        "save notice names the selected connection",
        notice.contains("selected") || notice.contains("saved"),
    );

    let again = controller.event(Some(&saved_state), "mcp_client_new", obj(vec![]), workspace);
    let discovered = controller.event(
        Some(state_of(&again)),
        "mcp_client_save_discover",
        connection_inputs("Discover", discover_endpoint, discover_token, true),
        workspace,
    );
    let discovered_state = state_of(&discovered);
    keep(
        &mut checks,
        "discover saves the submitted endpoint",
        text(child(discovered_state, "mcp"), "endpoint") == discover_endpoint
            && text(child(discovered_state, "mcp"), "key") == discover_token,
    );
    keep(
        &mut checks,
        "discover keeps the previously saved connection",
        saved_contains(discovered_state, endpoint) && saved_key(discovered_state, endpoint) == token,
    );
    keep(
        &mut checks,
        "discover starts a server request",
        purpose_of(discovered.get("effect")).starts_with("mcp_client_"),
    );
    keep(
        &mut checks,
        "discover notice names the selected connection",
        text(discovered_state, "notice").contains("selected") || text(discovered_state, "notice").contains("saved"),
    );

    let off = controller.event(Some(&saved_state), "mcp_client_new", obj(vec![]), workspace);
    let blocked = controller.event(
        Some(state_of(&off)),
        "mcp_client_save_discover",
        connection_inputs("Blocked", held_endpoint, "local-held-token", false),
        workspace,
    );
    let blocked_state = state_of(&blocked);
    let blocked_notice = text(blocked_state, "notice");
    keep(
        &mut checks,
        "discover with access off still saves the connection",
        text(child(blocked_state, "mcp"), "endpoint") == held_endpoint && saved_contains(blocked_state, endpoint),
    );
    keep(
        &mut checks,
        "discover with access off names why no request was sent",
        blocked_notice.contains("saved")
            && blocked_notice.contains("access is off")
            && purpose_of(blocked.get("effect")).is_empty(),
    );
    checks
}

fn connection_inputs(name: &str, endpoint: &str, token: &str, access: bool) -> Value {
    obj(vec![
        ("name".into(), s(name)),
        ("endpoint".into(), s(endpoint)),
        ("key".into(), s(token)),
        ("access".into(), b(access)),
    ])
}

fn state_of(envelope: &Value) -> &Value {
    envelope
        .get("state")
        .unwrap_or_else(|| panic!("event returned no state: {}", envelope.to_string()))
}

fn child<'a>(value: &'a Value, key: &str) -> &'a Value {
    static EMPTY: Value = Value::Null;
    value.get(key).unwrap_or(&EMPTY)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    match value.get(key) {
        Some(Value::Str(text)) => text,
        _ => "",
    }
}

fn purpose_of(effect: Option<&Value>) -> String {
    match effect {
        Some(Value::Obj(_)) => text(effect.unwrap(), "purpose").to_string(),
        _ => String::new(),
    }
}

fn button_events(envelope: &Value) -> Vec<String> {
    let Some(Value::Arr(buttons)) = envelope.get("ui").and_then(|ui| ui.get("modal")).and_then(|modal| modal.get("buttons")) else {
        return Vec::new();
    };
    buttons
        .iter()
        .filter_map(|button| match button.get("event") {
            Some(Value::Str(event)) => Some(event.clone()),
            _ => None,
        })
        .collect()
}

fn saved_contains(state: &Value, endpoint: &str) -> bool {
    match state.get("mcp_saved_connections") {
        Some(Value::Arr(rows)) => rows.iter().any(|row| text(row, "endpoint") == endpoint),
        _ => false,
    }
}

fn saved_key<'a>(state: &'a Value, endpoint: &str) -> &'a str {
    match state.get("mcp_saved_connections") {
        Some(Value::Arr(rows)) => rows
            .iter()
            .find(|row| text(row, "endpoint") == endpoint)
            .map(|row| text(row, "key"))
            .unwrap_or(""),
        _ => "",
    }
}

fn keep(checks: &mut Vec<String>, label: &str, ok: bool) {
    if !ok {
        panic!("{label}");
    }
    checks.push(label.to_string());
}
