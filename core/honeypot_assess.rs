//! Score a described target from traits already recorded. No new connection.

use super::*;

#[path = "honeypot_assess_model.rs"]
mod model;

pub(super) const TOOL: &str = "honeypot_assess";
pub(super) const REFERENCE: &str = "honeypot_assess(action:assess) scores one target from traits the caller already holds. Fields are target, technologies, service, banner, paths, url, hidden_fields, and open_ports. The score uses those recorded strings only. It does not open a socket. A high score is advisory: blocks and prompts stay false. If a project scope is declared, a target outside it is refused with an error.";

pub(super) fn validate(args: &Json) -> Result<()> {
    parsed(args)?;
    Ok(())
}

pub(super) fn read_only(args: &Json) -> bool {
    model::read_only_action(&text(args, "action"))
}

pub(super) fn check(_st: &Json, args: &Json) -> Result<()> {
    validate(args)
}

pub(super) fn execute(st: &mut Json, args: &Json, model_call: bool) -> Result<String> {
    let (target, traits) = parsed(args)?;
    harness_rules::check(st, TOOL, args, model_call)?;
    project_scope::require_if_set(st, &target)?;
    let scored = model::assess(&traits);
    let signals = scored
        .signals
        .iter()
        .map(|signal| {
            obj(vec![
                ("id", s(signal.id)),
                ("weight", Num(signal.weight.to_string())),
                ("detail", s(&signal.detail)),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("target", s(&target)),
        ("likelihood", Num(scored.likelihood.to_string())),
        ("level", s(scored.level)),
        ("signals", Arr(signals)),
        ("advisory", s(&scored.advisory)),
        ("blocks", Bool(scored.blocks)),
        ("prompts", Bool(scored.prompts)),
        ("used_network", Bool(scored.used_network)),
    ])
    .string())
}

fn parsed(args: &Json) -> Result<(String, model::Traits)> {
    let Obj(fields) = args else { return Err("Honeypot arguments must be an object".into()) };
    if text(args, "action") != "assess" {
        return Err("Choose assess for a recorded target".into());
    }
    let allowed = ["action", "target", "technologies", "service", "banner", "paths", "url", "hidden_fields", "open_ports"];
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Unexpected honeypot arguments".into());
    }
    let target = required_text(args, "target")?;
    let mut traits = model::Traits {
        service: optional_text(args, "service")?,
        banner: optional_text(args, "banner")?,
        url: optional_text(args, "url")?,
        ..model::Traits::default()
    };
    traits.technologies = string_list(args, "technologies")?;
    traits.paths = string_list(args, "paths")?;
    traits.hidden_fields = string_list(args, "hidden_fields")?;
    traits.open_ports = ports(args)?;
    if traits.technologies.len() > model::MAX_ITEMS || traits.paths.len() > model::MAX_ITEMS || traits.hidden_fields.len() > model::MAX_ITEMS || traits.open_ports.len() > model::MAX_ITEMS {
        return Err(format!("Each honeypot list holds at most {} entries", model::MAX_ITEMS));
    }
    Ok((target, traits))
}

fn required_text(args: &Json, key: &str) -> Result<String> {
    let value = optional_text(args, key)?;
    if value.is_empty() {
        return Err(format!("Honeypot {key} is required"));
    }
    Ok(value)
}

fn optional_text(args: &Json, key: &str) -> Result<String> {
    if get(args, key) == &Null {
        return Ok(String::new());
    }
    let value = get(args, key).text().map_err(|_| format!("Honeypot {key} must be text"))?;
    let value = value.trim();
    if value.len() > model::MAX_TEXT || value.chars().any(char::is_control) {
        return Err(format!("Honeypot {key} must be at most {} characters without control characters", model::MAX_TEXT));
    }
    Ok(value.to_string())
}

fn string_list(args: &Json, key: &str) -> Result<Vec<String>> {
    if get(args, key) == &Null {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in get(args, key).array().map_err(|_| format!("Honeypot {key} must be an array"))? {
        let value = item.text().map_err(|_| format!("Honeypot {key} entries must be text"))?;
        let value = value.trim();
        if value.is_empty() || value.len() > model::MAX_TEXT || value.chars().any(char::is_control) {
            return Err(format!("Honeypot {key} entries must be 1–{} characters", model::MAX_TEXT));
        }
        out.push(value.to_string());
    }
    Ok(out)
}

fn ports(args: &Json) -> Result<Vec<u16>> {
    if get(args, "open_ports") == &Null {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in get(args, "open_ports").array().map_err(|_| "Honeypot open_ports must be an array")? {
        let text = match &item {
            Num(value) | Str(value) => value.as_str(),
            _ => return Err("Honeypot open_ports entries must be integers".into()),
        };
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Honeypot open_ports entries must be integers".into());
        }
        let port: u32 = text.parse().map_err(|_| "Honeypot open_ports entries must be integers".to_string())?;
        if port == 0 || port > u32::from(u16::MAX) {
            return Err("Honeypot port is out of range".into());
        }
        out.push(port as u16);
    }
    Ok(out)
}

#[cfg(test)]
mod yolo_tests {
    use super::*;

    #[test]
    fn yolo_stands_down_with_zero_prompts_for_honeypot_assess() {
        let pending = obj(vec![("tool", s(TOOL)), ("args", obj(vec![("action", s("assess"))]))]);
        let yolo = obj(vec![("permission_mode", s("yolo"))]);
        assert!(!harness_rules::review_required(&yolo, &pending));
        assert!(permissions::stands_down(&yolo, &pending));
        let review = obj(vec![("permission_mode", s("review"))]);
        assert!(!permissions::stands_down(&review, &pending));
    }
}
