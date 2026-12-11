//! Bounded UI operations on a paired Android device. The existing native
//! debugging client carries only commands generated from validated inputs.
use super::{adb_tls, esc, hex_bytes, parse_object, required_str, restore_session, take_session, Json};
use std::collections::HashMap;

const UI_BYTES: usize = 32 * 1024;
const UI_CAPTURE_BYTES: usize = 256 * 1024;

pub fn validate(arguments: &str) -> Result<(), String> {
    request(&parse_object(arguments)?).map(|_| ())
}

pub(super) fn call(args: &HashMap<String, Json>) -> Result<String, String> {
    let (id, action) = request(args)?;
    let screenshot = matches!(&action, Action::Screen { .. });
    let zoom = matches!(&action, Action::Zoom { .. });
    let ui_tree = matches!(&action, Action::UiTree(_));
    let recent_app = matches!(&action, Action::RecentApp);
    let typing = matches!(&action, Action::TypeText(_));
    let (scope, protect_input) = if let Action::Screen { package, protect_input, .. } = &action {
        (package.clone(), *protect_input)
    } else if let Action::UiTree(package) | Action::Tap(_,_,package) = &action {
        (package.clone(), false)
    } else if let Action::Zoom { package, .. } = &action {
        (Some(package.clone()), false)
    } else {
        (None, false)
    };
    let open_package = if let Action::OpenApp(package) = &action { Some(package.clone()) } else { None };
    let command = action.command()?;
    let mut session = take_session(&id)?;
    let status = session.status();
    let result: Result<super::CommandOutput, String> = if status.secure && status.identity_confirmed && status.command_tier == "shell"
    {
        (|| {
            if screenshot {
                let first = observe_screen(&mut session, scope.as_deref(), &command, protect_input);
                if first.as_ref().is_ok_and(|output| output.partial)
                    || first.as_ref().is_err_and(|error| {
                        error.starts_with("secure write failed") || error.starts_with("secure read failed")
                            || error.contains("not connected") || error.contains("did not answer in time")
                            || error == "the device service closed the stream"
                    })
                {
                    session.reconnect_phone()?;
                    return observe_screen(&mut session, scope.as_deref(), &command, protect_input);
                }
                return first;
            }
            if let Some(package) = &scope { ensure_foreground(&mut session, package)?; }
            if typing {
                if session.shell(&Action::UiTree(None).command()?).is_ok_and(|snapshot|
                    password_field(&String::from_utf8_lossy(&snapshot.stdout), true))
                {
                    return Err("The password field is focused. Let the user enter the password directly in the app.".into());
                }
            }
            let output = if let Some(package) = &open_package {
                let resolution = session.shell(&format!("cmd package resolve-activity --brief --user current {package}"))?;
                let resolved = String::from_utf8_lossy(&resolution.stdout);
                let component = resolved.lines().rev().find(|line| component_for(line.trim(), package));
                let explicit = component.map(|component| format!("am start -W -n '{}'", component.trim()));
                let output = session.shell(explicit.as_deref().unwrap_or(&command))?;
                if !output.partial && output.exit_code == Some(0) { ensure_foreground(&mut session, package)?; }
                output
            } else { session.shell(&command)? };
            if let Some(package) = &scope { ensure_foreground(&mut session, package)?; }
            Ok(output)
        })()
    } else {
        Err("Open a paired, identity-confirmed wireless debugging session with root disabled".into())
    };
    restore_session(id, session);
    let output = result?;
    if output.partial {
        return Err("The Android response is incomplete. Close the session and reconnect before retrying.".into());
    }
    if output.exit_code != Some(0) {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail: String = detail.trim().chars().take(256).collect();
        return Err(format!("Android operation failed ({:?}) {detail}", output.exit_code));
    }
    if screenshot {
        if !output.stdout.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err("Android did not return a PNG screen image".into());
        }
        return Ok(format!("{{\"screen_png\":\"{}\",\"bytes\":{}}}", adb_tls::b64(&output.stdout), output.stdout.len()));
    }
    if zoom && !String::from_utf8_lossy(&output.stdout).contains("rllm-zoom") {
        let detail: String = String::from_utf8_lossy(&output.stderr).trim().chars().take(256).collect();
        return Err(format!("Android did not confirm the two-finger gesture. {detail}"));
    }
    let clipped = output.stdout.len() > UI_BYTES;
    let body = String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(UI_BYTES)]);
    let body = if ui_tree {
        private_tree(&body)
    } else if recent_app {
        return Ok(match recent_package(&body) {
            Some(package) => format!("{{\"package\":\"{}\"}}", esc(package)),
            None => "{\"package\":null}".into(),
        });
    } else {
        body.trim().to_owned()
    };
    Ok(format!("{{\"output\":\"{}\",\"truncated\":{clipped}}}", esc(&body)))
}

fn password_field(xml: &str, focused_only: bool) -> bool {
    xml.split('<').any(|node| {
        node.strip_prefix("node ").and_then(|node| node.split_once('>')).is_some_and(|(attributes, _)|
            attributes.contains(" password=\"true\"")
                && (!focused_only || attributes.contains(" focused=\"true\"")))
    })
}

fn private_tree(xml: &str) -> String {
    let mut clean = String::with_capacity(xml.len());
    for (index, element) in xml.split('<').enumerate() {
        if index == 0 { clean.push_str(element); continue; }
        let Some((node, tail)) = element.split_once('>') else { break; };
        clean.push('<');
        if node.starts_with("node ") && node.contains(" password=\"true\"") {
            let mut attributes = node.to_owned();
            for name in ["text", "content-desc"] {
                let key = format!(" {name}=\"");
                if let Some(start) = attributes.find(&key).map(|position| position + key.len()) {
                    if let Some(end) = attributes[start..].find('"') {
                        attributes.replace_range(start..start + end, "");
                    }
                }
            }
            clean.push_str(&attributes);
        } else {
            clean.push_str(node);
        }
        clean.push('>');
        clean.push_str(tail);
    }
    clean
}

fn recent_package(activity: &str) -> Option<&str> {
    activity.lines().filter(|line| line.trim_start().starts_with("* Task{") && line.contains(" type=standard "))
        .filter_map(|line| {
            let affinity = line.split_whitespace().find_map(|part| part.strip_prefix("A="))?;
            affinity.split_once(':').map(|(_, package)| package)
        })
        .find(|package| !matches!(*package, "com.local.client" | "com.local.client.lab")
            && validate_package(package).is_ok())
}

#[cfg(test)]
#[test]
fn phone_observations_preserve_controls_without_password_values() {
    let xml = r#"<hierarchy><node text="Sign in" password="false" focused="false" /><node text="secret-text" content-desc="secret-description" password="true" focused="true" /><node text="incomplete-private-text""#;
    assert!(password_field(xml, true));
    let redacted = private_tree(xml);
    assert!(redacted.contains("Sign in"));
    assert!(redacted.contains("password=\"true\""));
    assert!(!redacted.contains("secret-text"));
    assert!(!redacted.contains("secret-description"));
    assert!(!redacted.contains("incomplete-private-text"));
}

#[cfg(test)]
#[test]
fn recent_phone_app_skips_rllm_and_the_launcher() {
    let tasks = "  * Task{x type=standard A=10115:com.local.client.lab U=0}\n  * Task{y type=home A=10001:com.android.launcher U=0}\n  * Task{z type=standard A=10301:com.acme.calendar U=0}";
    assert_eq!(recent_package(tasks), Some("com.acme.calendar"));
}

fn observe_screen(session: &mut super::Session, package: Option<&str>, command: &str, protect_input: bool) -> Result<super::CommandOutput, String> {
    if let Some(package) = package { ensure_foreground(session, package)?; }
    if protect_input && session.shell(&Action::UiTree(None).command()?).is_ok_and(|snapshot|
        password_field(&String::from_utf8_lossy(&snapshot.stdout), false))
    {
        return Err("The current Android screen has a password field. Let the user enter the password directly, then continue using the new screen.".into());
    }
    let output = session.phone_observation(command)?;
    if let Some(package) = package { ensure_foreground(session, package)?; }
    Ok(output)
}

fn ensure_foreground(session: &mut super::Session, package: &str) -> Result<(), String> {
    let foreground = session.shell("dumpsys activity activities | grep -m 1 topResumedActivity")?;
    let name = format!("{package}/");
    if !foreground.partial && foreground.exit_code == Some(0)
        && String::from_utf8_lossy(&foreground.stdout).split_whitespace().any(|field| field.starts_with(&name))
    {
        return Ok(());
    }
    Err("The requested Android app is not in the foreground. Bring that app into view before capturing.".into())
}

fn component_for(component: &str, package: &str) -> bool {
    component.split_once('/').is_some_and(|(owner, class)|
        owner == package && !class.is_empty() && class.len() <= 512 &&
        class.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$')))
}

enum Action {
    Info,
    Foreground,
    Apps,
    RecentApp,
    UiTree(Option<String>),
    Screen { package: Option<String>, settle_ms: u64, protect_input: bool },
    OpenApp(String),
    EmailCompose(Option<String>),
    CalendarDraft { package: String, title: String, local_start: String },
    CalendarSave,
    Zoom { package: String, inward: bool },
    BrowserSearch { package: String, query: String },
    Tap(u64, u64, Option<String>),
    Swipe(u64, u64, u64, u64, u64),
    Press(&'static str),
    TypeText(String),
}

impl Action {
    fn command(self) -> Result<String, String> {
        Ok(match self {
            Self::Info => "getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.version.sdk; wm size".into(),
            Self::Foreground => "dumpsys window | grep -m 4 -E 'mCurrentFocus|mFocusedApp'".into(),
            Self::Apps => r"{ pm list packages -3; cmd package query-activities --components -a android.intent.action.MAIN -c android.intent.category.LAUNCHER | sed -n 's|^\([A-Za-z0-9_.]*\)/.*|package:\1|p'; } | sort -u".into(),
            Self::RecentApp => format!("dumpsys activity activities | head -c {}", UI_BYTES + 1),
            Self::Screen { settle_ms: 0, .. } => "screencap -p".into(),
            Self::Screen { settle_ms, .. } => format!("sleep {}.{:03}; screencap -p", settle_ms / 1000, settle_ms % 1000),
            Self::Zoom { inward, .. } => zoom_command(inward),
            Self::UiTree(_) => {
                let suffix = hex_bytes(&adb_tls::random_bytes(12)?);
                let path = format!("/data/local/tmp/rllm-ui-{suffix}.xml");
                format!("trap 'rm -f {path}' EXIT; uiautomator dump {path} >/dev/null && head -c {UI_CAPTURE_BYTES} {path}")
            }
            Self::OpenApp(package) => format!("am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p {package}"),
            Self::EmailCompose(package) => format!("am start -W -a android.intent.action.SENDTO -d 'mailto:'{}",package.map(|pkg|format!(" -p {pkg}")).unwrap_or_default()),
            Self::CalendarSave => return Err("The Calendar provider is available on the local Android host. For a remote calendar use calendar_draft, inspect the editor and verify a requested save.".into()),
            Self::CalendarDraft { package, title, local_start } => {
                let date = local_start.replace('T'," ");
                let escaped = title.replace('\'', "'\\''");
                format!("t=$(date -d '{date}:00' +%s) && am start -W -a android.intent.action.INSERT -t vnd.android.cursor.dir/event -p {package} --es title '{escaped}' --el beginTime \"${{t}}000\"")
            }
            Self::BrowserSearch { package, query } => {
                let query = encode_search_query(&query);
                format!("am start -W -a android.intent.action.VIEW -d 'https://www.google.com/search?q={query}' -p {package}")
            }
            Self::Tap(x, y, _) => format!("input tap {x} {y}"),
            Self::Swipe(x, y, to_x, to_y, ms) => format!("input swipe {x} {y} {to_x} {to_y} {ms}"),
            Self::Press(key) => format!("input keyevent {key}"),
            Self::TypeText(value) => format!("input text '{}'", value.replace(' ', "%s").replace('\'', "'\\''")),
        })
    }
}

fn request(args: &HashMap<String, Json>) -> Result<(String, Action), String> {
    let id = required_str(args, "session")?;
    let name = required_str(args, "action")?;
    if id.len() > 128 || id.chars().any(char::is_control) {
        return Err("Use the session identifier returned by the connection".into());
    }
    let (keys, action): (&[&str], Action) = match name.as_str() {
        "info" => (&[], Action::Info),
        "foreground" => (&[], Action::Foreground),
        "apps" => (&[], Action::Apps),
        "recent_app" => (&[], Action::RecentApp),
        "ui_tree" => {
            let package = args.get("package").map(|_| required_str(args, "package")).transpose()?;
            if let Some(package) = &package { validate_package(package)?; }
            (&["package"], Action::UiTree(package))
        }
        "screen" => {
            let package = args.get("package").map(|_| required_str(args, "package")).transpose()?;
            if let Some(package) = &package { validate_package(package)?; }
            let settle_ms = if args.contains_key("settle_ms") { number(args, "settle_ms", 0, 1500)? } else { 0 };
            let protect_input = match args.get("protect_input") {
                None | Some(Json::Bool(false)) => false,
                Some(Json::Bool(true)) => true,
                _ => return Err("protect_input must be boolean".into()),
            };
            (&["package", "settle_ms", "protect_input"], Action::Screen { package, settle_ms, protect_input })
        }
        "zoom" => {
            let package = required_str(args, "package")?;
            validate_package(&package)?;
            let inward = match required_str(args, "direction")?.as_str() {
                "out" => true,
                "in" => false,
                _ => return Err("Use direction in or out for zoom".into()),
            };
            (&["package", "direction"], Action::Zoom { package, inward })
        }
        "open_app" => {
            let package = required_str(args, "package")?;
            validate_package(&package)?;
            (&["package"], Action::OpenApp(package))
        }
        "email_compose" => {
            let pkg=args.get("package").map(|_|required_str(args,"package")).transpose()?;
            if let Some(pkg)=&pkg {validate_package(pkg)?;}
            (&["package"],Action::EmailCompose(pkg))
        }
        "calendar_draft" | "calendar_save" => {
            let package=required_str(args,"package")?;
            validate_package(&package)?;
            let title=required_str(args,"title")?;
            let local_start=required_str(args,"local_start")?;
            let template=b"0000-00-00T00:00";
            if title.is_empty() || title.len()>256 || title.chars().any(char::is_control) ||
                local_start.len()!=template.len() || !local_start.bytes().zip(template).all(|(b,t)|if *t==b'0'{b.is_ascii_digit()}else{b==*t}) {
                return Err("Give an event title and a local start in YYYY-MM-DDTHH:MM format.".into());
            }
            let action=if name=="calendar_save"{Action::CalendarSave}else{Action::CalendarDraft {package,title,local_start}};
            (&["package","title","local_start"],action)
        }
        "browser_search" => {
            let query = required_str(args, "query")?;
            let query = query.trim();
            if query.is_empty() || query.len() > 1024 || query.chars().any(char::is_control) {
                return Err("Enter a browser search of up to 1024 UTF-8 bytes without control characters".into());
            }
            let package = match args.get("package") {
                None => "com.android.chrome".to_owned(),
                Some(_) => required_str(args, "package")?,
            };
            validate_package(&package)?;
            (&["package", "query"], Action::BrowserSearch { package, query: query.to_owned() })
        }
        "tap" => {
            let pkg=args.get("package").map(|_|required_str(args,"package")).transpose()?;
            if let Some(pkg)=&pkg { validate_package(pkg)?; }
            (&["x","y","package"],Action::Tap(coordinate(args,"x")?,coordinate(args,"y")?,pkg))
        }
        "long_press" => {
            let x = coordinate(args, "x")?;
            let y = coordinate(args, "y")?;
            let duration = if args.contains_key("duration_ms") { number(args, "duration_ms", 500, 5_000)? } else { 750 };
            (&["x", "y", "duration_ms"], Action::Swipe(x, y, x, y, duration))
        }
        "swipe" => (&["x", "y", "to_x", "to_y", "duration_ms"], Action::Swipe(
            coordinate(args, "x")?, coordinate(args, "y")?,
            coordinate(args, "to_x")?, coordinate(args, "to_y")?,
            number(args, "duration_ms", 1, 5_000)?,
        )),
        "press" => {
            let key = match required_str(args, "key")?.as_str() {
                "back" => "KEYCODE_BACK",
                "home" => "KEYCODE_HOME",
                "enter" => "KEYCODE_ENTER",
                "tab" => "KEYCODE_TAB",
                "up" => "KEYCODE_DPAD_UP",
                "down" => "KEYCODE_DPAD_DOWN",
                "left" => "KEYCODE_DPAD_LEFT",
                "right" => "KEYCODE_DPAD_RIGHT",
                _ => return Err("Choose back, home, enter, tab, up, down, left or right".into()),
            };
            (&["key"], Action::Press(key))
        }
        "type_text" => {
            let value = required_str(args, "text")?;
            if value.len() > 512 || !value.bytes().all(|byte| (32..=126).contains(&byte)) || value.contains("%s") {
                return Err("Android debugging input accepts up to 512 printable ASCII characters, excluding the reserved %s sequence".into());
            }
            (&["text"], Action::TypeText(value))
        }
        _ => return Err("Unknown Android phone action".into()),
    };
    if args.keys().any(|key| !["session", "action"].contains(&key.as_str()) && !keys.contains(&key.as_str())) {
        return Err("Unexpected argument for this Android phone action".into());
    }
    Ok((id, action))
}

fn package_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn validate_package(package: &str) -> Result<(), String> {
    if package.len() <= 255 && package.contains('.') && package.split('.').all(package_segment) {
        Ok(())
    } else {
        Err("Enter a valid Android package identifier".into())
    }
}

// Android's built-in input tool registers a temporary two-contact touch screen.
// It accepts Linux input events in slot order. Coordinates use a normalized
// square, so a pinch stays centered without assuming physical display pixels.
fn zoom_command(inward: bool) -> String {
    use std::fmt::Write;
    const REGISTER: &str = r#"{"id":1,"command":"register","name":"RLLM Touch","vid":0,"pid":0,"bus":"usb","configuration":[{"type":100,"data":[1,3]},{"type":101,"data":[330]},{"type":103,"data":[47,53,54,57]},{"type":110,"data":[1]}],"abs_info":[{"code":47,"info":{"value":0,"minimum":0,"maximum":1,"fuzz":0,"flat":0,"resolution":0}},{"code":53,"info":{"value":0,"minimum":0,"maximum":999,"fuzz":0,"flat":0,"resolution":0}},{"code":54,"info":{"value":0,"minimum":0,"maximum":999,"fuzz":0,"flat":0,"resolution":0}},{"code":57,"info":{"value":0,"minimum":0,"maximum":65535,"fuzz":0,"flat":0,"resolution":0}}]}"#;
    const RELEASE: &str = r#"{"id":1,"command":"inject","events":[3,47,0,3,57,-1,3,47,1,3,57,-1,1,330,0,0,0,0]}"#;
    const SYNC: &str = r#"{"id":1,"command":"sync","syncToken":"rllm-zoom"}"#;
    let (start, end) = if inward { (270, 75) } else { (75, 270) };
    let mut command = format!("printf '%s\\n' '{REGISTER}\n");
    writeln!(command, r#"{{"id":1,"command":"delay","duration":350}}"#).unwrap();
    writeln!(command,
        r#"{{"id":1,"command":"inject","events":[1,330,1,3,47,0,3,57,1,3,53,{},3,54,500,3,47,1,3,57,2,3,53,{},3,54,500,0,0,0]}}"#,
        500 - start, 500 + start,
    ).unwrap();
    for step in 1..=12 {
        let distance = start + (end - start) * step / 12;
        writeln!(command, r#"{{"id":1,"command":"delay","duration":30}}"#).unwrap();
        writeln!(command,
            r#"{{"id":1,"command":"inject","events":[3,47,0,3,53,{},3,47,1,3,53,{},0,0,0]}}"#,
            500 - distance, 500 + distance,
        ).unwrap();
    }
    writeln!(command, r#"{{"id":1,"command":"delay","duration":45}}"#).unwrap();
    write!(command, "{RELEASE}\n{SYNC}' | uinput -").unwrap();
    command
}

fn encode_search_query(query: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(query.len());
    for byte in query.bytes() {
        match byte {
            b' ' => encoded.push('+'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => write!(encoded, "%{byte:02X}").expect("writing to a String cannot fail"),
        }
    }
    encoded
}

fn coordinate(args: &HashMap<String, Json>, key: &str) -> Result<u64, String> {
    number(args, key, 0, 32_767)
}

fn number(args: &HashMap<String, Json>, key: &str, min: u64, max: u64) -> Result<u64, String> {
    match args.get(key) {
        Some(Json::Num(value)) if (min..=max).contains(value) => Ok(*value),
        _ => Err(format!("{key} must be an integer from {min} to {max}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_fixed_commands_from_typed_arguments() {
        for (input, command) in [
            (r#"{"session":"phone","action":"tap","x":0,"y":1080}"#, "input tap 0 1080"),
            (r#"{"session":"phone","action":"long_press","x":12,"y":34}"#, "input swipe 12 34 12 34 750"),
            (r#"{"session":"phone","action":"press","key":"back"}"#, "input keyevent KEYCODE_BACK"),
            (r#"{"session":"phone","action":"type_text","text":"one two's; $HOME"}"#, "input text 'one%stwo'\\''s;%s$HOME'"),
            (r#"{"session":"phone","action":"browser_search","query":"My café's GPU & price"}"#, "am start -W -a android.intent.action.VIEW -d 'https://www.google.com/search?q=My+caf%C3%A9%27s+GPU+%26+price' -p com.android.chrome"),
            (r#"{"session":"phone","action":"screen","package":"air.com.midjiwan.polytopia"}"#, "screencap -p"),
        ] {
            let args = parse_object(input).unwrap();
            assert_eq!(request(&args).unwrap().1.command().unwrap(), command);
        }
    }

    #[test]
    fn zoom_uses_a_scoped_two_contact_pinch() {
        let out = parse_object(r#"{"session":"phone","action":"zoom","package":"com.example.game","direction":"out"}"#).unwrap();
        let input = parse_object(r#"{"session":"phone","action":"zoom","package":"com.example.game","direction":"in"}"#).unwrap();
        let (_, out) = request(&out).unwrap();
        let (_, input) = request(&input).unwrap();
        let out = out.command().unwrap();
        let input = input.command().unwrap();
        assert!(out.contains("3,53,230,3,54,500,3,47,1,3,57,2,3,53,770"));
        assert!(out.contains("3,53,425,3,47,1,3,53,575"));
        assert!(input.contains("3,53,425,3,54,500,3,47,1,3,57,2,3,53,575"));
        for command in [&out, &input] {
            assert!(command.contains("3,57,-1,3,47,1,3,57,-1"));
            assert!(command.ends_with("' | uinput -"));
        }
        assert!(validate(r#"{"session":"phone","action":"zoom","direction":"out"}"#).is_err());
        assert!(validate(r#"{"session":"phone","action":"zoom","package":"com.example.game","direction":"left"}"#).is_err());
    }

    #[test]
    fn rejects_shell_and_out_of_range_input() {
        for input in [
            r#"{"session":"phone","action":"shell","command":"id"}"#,
            r#"{"session":"phone","action":"info","command":"id"}"#,
            r#"{"session":"phone","action":"open_app","package":"com.example;id"}"#,
            r#"{"session":"phone","action":"tap","x":"1","y":0}"#,
            r#"{"session":"phone","action":"tap","x":32768,"y":0}"#,
            r#"{"session":"phone","action":"press","key":"power"}"#,
            r#"{"session":"phone","action":"type_text","text":"reserved%s"}"#,
            r#"{"session":"phone","action":"browser_search","query":"GPU","package":"com.android.chrome;id"}"#,
            r#"{"session":"phone","action":"screen","package":"air.com.midjiwan.polytopia;id"}"#,
        ] {
            assert!(validate(input).is_err(), "accepted {input}");
        }
        assert!(component_for("com.example/.Game$Launcher", "com.example"));
        assert!(!component_for("other.example/.Game", "com.example"));
        assert!(!component_for("com.example/.Game';id", "com.example"));
    }
}
