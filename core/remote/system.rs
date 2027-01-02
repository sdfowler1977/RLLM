//! Remote control area: appearance, theme, resources/memory policy,
//! automatic updates, configuration export, diagnostics, capabilities, and platform callbacks.

use super::*;


fn theme_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("dark".into(), "Dark".into()),
        ("light".into(), "Light".into()),
    ]
}

fn background_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("waves".into(), "Waves".into()),
        ("solid".into(), "Solid color".into()),
        ("image".into(), "Selected image".into()),
    ]
}

fn font_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("sans-serif".into(), "Sans serif".into()),
        ("sans-serif-rounded".into(), "Rounded".into()),
        ("serif".into(), "Serif".into()),
    ]
}

fn scale_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("100".into(), "100%".into()),
        ("115".into(), "115%".into()),
        ("130".into(), "130%".into()),
        ("150".into(), "150%".into()),
        ("175".into(), "175%".into()),
        ("200".into(), "200%".into()),
    ]
}

fn appearance_inputs(st: &Json, params: &Json) -> Json {
    let cur = super::super::interaction::appearance(st);
    let cur_theme = {
        let t = super::super::interaction::theme(st);
        if t.is_empty() { "dark".into() } else { t }
    };
    let pick_str = |key: &str, default: &str| -> String {
        let v = param_text(params, key);
        if !v.is_empty() {
            return v;
        }
        let saved = text(&cur, key);
        if !saved.is_empty() { saved } else { default.into() }
    };
    let scale = {
        let v = param_text(params, "scale");
        if !v.is_empty() {
            v
        } else {
            let n = number(&cur, "scale");
            if n == 0 { "100".into() } else { n.to_string() }
        }
    };
    let color = |key: &str| -> String {
        if get(params, key) != &Null {
            param_text(params, key)
        } else {
            text(&cur, key)
        }
    };
    obj(vec![
        ("theme", s(&if param_text(params, "theme").is_empty() { cur_theme } else { param_text(params, "theme") })),
        ("background", s(&pick_str("background", "waves"))),
        ("font", s(&pick_str("font", "sans-serif"))),
        ("scale", s(&scale)),
        ("accent", s(&color("accent"))),
        ("ink", s(&color("ink"))),
        ("surface", s(&color("surface"))),
    ])
}

// ----------------------------------------------------------------- plans

fn plan_set_theme(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let theme = param_text(params, "theme");
    Ok(vec![bare(&format!("theme:{theme}"))])
}

fn plan_save_appearance(st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![step("appearance_save", appearance_inputs(st, params))])
}

fn plan_preview_appearance(st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![step("appearance_preview", appearance_inputs(st, params))])
}

fn plan_reset_appearance(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("appearance_reset")])
}

fn plan_save_resources(st: &Json, params: &Json) -> Result<Vec<Step>> {
    let current = get(st, "resources");
    let performance = if get(params, "performance") != &Null {
        boolean(params, "performance")
    } else {
        boolean(current, "performance")
    };
    let percent = if get(params, "percent") != &Null {
        number(params, "percent")
    } else {
        let saved = number(current, "percent");
        if saved == 0 { 75 } else { saved }
    };
    let local = if get(params, "local") != &Null {
        boolean(params, "local")
    } else {
        text(st, "capability_mode") == "local"
    };
    let fallback = if get(params, "fallback") != &Null {
        boolean(params, "fallback")
    } else {
        boolean(current, "fallback")
    };
    let turn_step_budget = if get(params, "turn_step_budget") != &Null {
        number(params, "turn_step_budget")
    } else {
        crate::turn_budget::configured_step_budget(st)
    };
    let turn_time_budget_seconds = if get(params, "turn_time_budget_seconds") != &Null {
        number(params, "turn_time_budget_seconds") as u64
    } else {
        crate::turn_budget::configured_time_budget_secs(st)
    };
    let stream_stall_seconds = if get(params, "stream_stall_seconds") != &Null {
        number(params, "stream_stall_seconds") as u64
    } else {
        crate::turn_budget::configured_stream_stall_secs(st)
    };
    let inputs = obj(vec![
        ("performance", Bool(performance)),
        ("percent", s(&percent.to_string())),
        ("local", Bool(local)),
        ("fallback", Bool(fallback)),
        ("turn_step_budget", s(&turn_step_budget.to_string())),
        ("turn_time_budget_seconds", s(&turn_time_budget_seconds.to_string())),
        ("stream_stall_seconds", s(&stream_stall_seconds.to_string())),
    ]);
    Ok(vec![bare("resources_edit"), step("resources_save", inputs)])
}

fn plan_toggle_auto_updates(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("toggle_auto_updates")])
}

fn plan_export_configuration(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("configuration_export")])
}

fn plan_direct_ui_settings(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("direct_ui_settings")])
}

// --------------------------------------------------------------- params

const THEME_PARAMS: &[Param] = &[
    Param { key: "theme", label: "Theme", kind: Kind::Choice(theme_options), required: true },
];

const APPEARANCE_PARAMS: &[Param] = &[
    Param { key: "theme", label: "Theme", kind: Kind::Choice(theme_options), required: true },
    Param { key: "background", label: "Background", kind: Kind::Choice(background_options), required: true },
    Param { key: "font", label: "Font", kind: Kind::Choice(font_options), required: true },
    Param { key: "scale", label: "Text size", kind: Kind::Choice(scale_options), required: true },
    Param { key: "accent", label: "Accent color (#RRGGBB; blank = theme)", kind: Kind::Text, required: false },
    Param { key: "ink", label: "Text color (#RRGGBB; blank = theme)", kind: Kind::Text, required: false },
    Param { key: "surface", label: "Background color (#RRGGBB; blank = theme)", kind: Kind::Text, required: false },
];

const RESOURCES_PARAMS: &[Param] = &[
    Param { key: "performance", label: "Performance mode", kind: Kind::Check, required: false },
    Param { key: "percent", label: "Performance memory limit (%)", kind: Kind::Number(50, 95), required: false },
    Param { key: "local", label: "Pause remote model requests (local-only mode)", kind: Kind::Check, required: false },
    Param { key: "fallback", label: "Use next compatible profile on pre-send failure", kind: Kind::Check, required: false },
    Param { key: "turn_step_budget", label: "Per-turn tool-step budget (0 = unlimited)", kind: Kind::Number(0, 10000), required: false },
    Param { key: "turn_time_budget_seconds", label: "Per-turn time budget in seconds (0 = unlimited)", kind: Kind::Number(0, 86400), required: false },
    Param { key: "stream_stall_seconds", label: "Model stream stall timeout in seconds", kind: Kind::Number(1, 3600), required: false },
];

const COMMANDS: &[Command] = &[
    Command {
        id: "system.set_theme",
        title: "Set theme",
        scope: Scope::Configure,
        params: THEME_PARAMS,
        plan: plan_set_theme,
        covers: &["theme:*"],
    },
    Command {
        id: "system.save_appearance",
        title: "Save appearance",
        scope: Scope::Configure,
        params: APPEARANCE_PARAMS,
        plan: plan_save_appearance,
        covers: &["appearance_save"],
    },
    Command {
        id: "system.preview_appearance",
        title: "Preview appearance",
        scope: Scope::Configure,
        params: APPEARANCE_PARAMS,
        plan: plan_preview_appearance,
        covers: &["appearance_preview"],
    },
    Command {
        id: "system.reset_appearance",
        title: "Reset appearance",
        scope: Scope::Configure,
        params: &[],
        plan: plan_reset_appearance,
        covers: &["appearance_reset"],
    },
    Command {
        id: "system.save_resources",
        title: "Save resource policy and mode",
        scope: Scope::Admin,
        params: RESOURCES_PARAMS,
        plan: plan_save_resources,
        covers: &["resources_edit", "resources_save"],
    },
    Command {
        id: "system.toggle_auto_updates",
        title: "Toggle automatic updates",
        scope: Scope::Configure,
        params: &[],
        plan: plan_toggle_auto_updates,
        covers: &["toggle_auto_updates"],
    },
    Command {
        id: "system.export_configuration",
        title: "Export configuration snapshot",
        scope: Scope::Operate,
        params: &[],
        plan: plan_export_configuration,
        covers: &["configuration_export"],
    },
    Command {
        id: "system.open_direct_ui_settings",
        title: "Open Android on-device control settings",
        scope: Scope::Configure,
        params: &[],
        plan: plan_direct_ui_settings,
        covers: &["direct_ui_settings"],
    },
];

const VIEWS: &[&str] = &[
    "appearance",
    "back",
    "capabilities",
    "close",
    "config",
    "configuration",
    "diagnostics",
    "navigation",
    "observability",
    "settings",
];

const INTERNAL: &[(&str, &str)] = &[
    ("resume", "Host platform startup and lifecycle resume callback"),
    ("viewport", "Host window or display viewport geometry callback"),
];

// ------------------------------------------------------------ projection

const CAPABILITIES_INVESTIGATION: &str = "Question and design journals connect plans, evidence, hypotheses, original design notes, finite checks and item assessments. Workspace inspection and comparison support selected files and directories, complete-file digests, source/data/media/binary observations, retained evidence graphs, reviewed experiments and reconstruction. Ordinary, recursive, delegated, manual and headless workflows share the Rust engine.";
const CAPABILITIES_SUMMARY: &str = "Server profiles; four text API formats with incremental replies and partial-reply retention; child-agent result returns; MCP discovery, calls, session controls and negotiation; encrypted local history and conversation branching; workspace file tools; reviewed agent operations; device attachments and text-document import; WebDAV browsing, reading, snapshots, reviewed file creation, revision-aware text updates, folder creation and network-to-project copy; shell syntax checking and execution; authenticated local JSON API gateway; standalone JSON-lines controller, read-only MCP and ACP v1 workspace sessions over standard streams, and opt-in local A2A workspace tasks.";

fn project(st: &Json) -> Json {
    let app = super::super::interaction::appearance(st);
    let active_theme = {
        let t = super::super::interaction::theme(st);
        if t.is_empty() { "dark".into() } else { t }
    };
    let saved_theme = {
        let t = text(st, "theme");
        if t.is_empty() { "dark".into() } else { t }
    };
    let font = {
        let v = text(&app, "font");
        if v.is_empty() { "sans-serif".into() } else { v }
    };
    let background = {
        let v = text(&app, "background");
        if v.is_empty() { "waves".into() } else { v }
    };
    let scale = {
        let n = number(&app, "scale");
        if n == 0 { 100 } else { n }
    };
    let appearance = obj(vec![
        ("theme", s(&active_theme)),
        ("saved_theme", s(&saved_theme)),
        ("preview_active", Bool(get(st, "appearance_preview") != &Null)),
        ("font", s(&font)),
        ("background", s(&background)),
        ("scale", Num(scale.to_string())),
        ("accent", s(&text(&app, "accent"))),
        ("ink", s(&text(&app, "ink"))),
        ("surface", s(&text(&app, "surface"))),
        ("wallpaper_set", Bool(!text(&app, "wallpaper").is_empty())),
    ]);

    let res = get(st, "resources");
    let percent = {
        let n = number(res, "percent");
        if n == 0 { 75 } else { n }
    };
    let capability_mode = {
        let m = text(st, "capability_mode");
        if m.is_empty() { "assisted".into() } else { m }
    };
    let policy_raw = get(st, "policy");
    let policy = pick(
        policy_raw,
        &["mode", "workers", "budget_bytes", "response_bytes", "measured", "heap_bytes"],
    );
    let resources = obj(vec![
        ("performance", Bool(boolean(res, "performance"))),
        ("percent", Num(percent.to_string())),
        ("local", Bool(capability_mode == "local")),
        ("capability_mode", s(&capability_mode)),
        ("fallback", Bool(boolean(res, "fallback"))),
        ("policy", policy),
    ]);

    let updates = obj(vec![
        ("auto_updates", Bool(boolean(st, "auto_updates"))),
        ("status", s(&text(st, "update_status"))),
    ]);

    let primary_profile = super::super::profile(st).unwrap_or(Null);
    let export_pending = get(st, "export_pending");
    let configuration = obj(vec![
        ("server", s(&super::super::endpoint_summary(&text(&primary_profile, "endpoint")))),
        ("profile_name", s(&text(&primary_profile, "name"))),
        ("profile_model", s(&text(&primary_profile, "model"))),
        ("profile_protocol", s(&text(&primary_profile, "protocol"))),
        ("export_pending", Bool(*export_pending != Null)),
        ("export_name", s(&text(export_pending, "name"))),
        ("export_phase", s(&text(export_pending, "phase"))),
        ("export_bytes", Num(number(export_pending, "bytes").to_string())),
    ]);

    let capabilities = obj(vec![
        ("investigation", s(CAPABILITIES_INVESTIGATION)),
        ("summary", s(CAPABILITIES_SUMMARY)),
        ("android_direct_ui", Bool(cfg!(target_os = "android"))),
    ]);

    let rows = super::super::monitor::selected(st);
    let errors = rows.iter().filter(|r| text(r, "outcome") == "error").count();
    let cancelled = rows.iter().filter(|r| text(r, "outcome") == "cancelled").count();
    let completed = rows.len().saturating_sub(cancelled);
    let error_rate = if completed == 0 {
        "unavailable".to_string()
    } else {
        format!("{:.1}%", 100.0 * errors as f64 / completed as f64)
    };
    let last = rows.last().cloned().unwrap_or(Null);
    let recent: Vec<Json> = rows
        .iter()
        .rev()

        .map(|r| {
            obj(vec![
                ("outcome", s(&text(r, "outcome"))),
                ("phase", s(&text(r, "phase"))),
                ("model", s(&text(r, "model"))),
                ("elapsed_ms", Num(number(r, "elapsed_ms").to_string())),
                ("received_bytes", Num(number(r, "received_bytes").to_string())),
            ])
        })
        .collect();
    let diagnostics = obj(vec![
        ("local_rate", s(&super::super::throughput::label(get(st, "local_rate")))),
        ("local_rate_method", s(super::super::throughput::METHOD)),
        ("telemetry", s(&super::super::telemetry_summary(get(st, "telemetry")))),
        ("total_requests", Num(rows.len().to_string())),
        ("errors", Num(errors.to_string())),
        ("cancelled", Num(cancelled.to_string())),
        ("error_rate", s(&error_rate)),
        ("last_elapsed_ms", Num(number(&last, "elapsed_ms").to_string())),
        ("last_first_byte_ms", Num(number(&last, "first_byte_ms").to_string())),
        ("last_first_text_ms", Num(number(&last, "first_text_ms").to_string())),
        ("last_received_bytes", Num(number(&last, "received_bytes").to_string())),
        ("last_sent_bytes", Num(number(&last, "sent_bytes").to_string())),
        ("recent", Arr(recent)),
    ]);

    obj(vec![
        ("appearance", appearance),
        ("resources", resources),
        ("updates", updates),
        ("configuration", configuration),
        ("capabilities", capabilities),
        ("diagnostics", diagnostics),
        ("busy", Bool(boolean(st, "busy"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
    ])
}

// ---------------------------------------------------------------- screen

fn appearance_form_values(app: &Json) -> Json {
    obj(vec![
        ("theme", s(&text(app, "theme"))),
        ("background", s(&text(app, "background"))),
        ("font", s(&text(app, "font"))),
        ("scale", s(&number(app, "scale").to_string())),
        ("accent", s(&text(app, "accent"))),
        ("ink", s(&text(app, "ink"))),
        ("surface", s(&text(app, "surface"))),
    ])
}

fn screen(sc: &Screen) -> Json {
    let pg = page(sc.view);
    let app = get(sc.data, "appearance");
    let res = get(sc.data, "resources");
    let upd = get(sc.data, "updates");
    let cfg = get(sc.data, "configuration");
    let cap = get(sc.data, "capabilities");
    let diag = get(sc.data, "diagnostics");

    if pg == "appearance" {
        let details = vec![
            ("Theme", text(app, "theme")),
            ("Preview active", if boolean(app, "preview_active") { "Yes".into() } else { "No".into() }),
            ("Background", text(app, "background")),
            ("Font", text(app, "font")),
            ("Text size", format!("{}%", number(app, "scale"))),
            ("Accent color", if text(app, "accent").is_empty() { "Theme default".into() } else { text(app, "accent") }),
            ("Text color", if text(app, "ink").is_empty() { "Theme default".into() } else { text(app, "ink") }),
            ("Surface color", if text(app, "surface").is_empty() { "Theme default".into() } else { text(app, "surface") }),
        ];
        let actions = vec![
            view("Edit and save appearance", "system", "appearance_save", ""),
            view("Preview appearance", "system", "appearance_preview", ""),
            call("Dark theme", "system.set_theme", &[("theme", "dark")]),
            call("Light theme", "system.set_theme", &[("theme", "light")]),
            call("Reset appearance", "system.reset_appearance", &[]),
        ];
        return card("Appearance", &details, actions);
    }

    if pg == "appearance_save" {
        return form(sc.catalog, "system.save_appearance", &appearance_form_values(app), Some("Save appearance"));
    }

    if pg == "appearance_preview" {
        return form(sc.catalog, "system.preview_appearance", &appearance_form_values(app), Some("Preview appearance"));
    }

    if pg == "resources" {
        let values = obj(vec![
            ("performance", Bool(boolean(res, "performance"))),
            ("percent", Num(number(res, "percent").to_string())),
            ("local", Bool(boolean(res, "local"))),
            ("fallback", Bool(boolean(res, "fallback"))),
        ]);
        return form(sc.catalog, "system.save_resources", &values, Some("Resources and mode"));
    }

    if pg == "configuration" {
        let policy = get(res, "policy");
        let budget = format!(
            "{} bytes (measured: {})",
            number(policy, "budget_bytes"),
            if boolean(policy, "measured") { "yes" } else { "no" }
        );
        let mut details = vec![
            ("Model server", if text(cfg, "server").is_empty() { "None".into() } else { text(cfg, "server") }),
            ("Model", if text(cfg, "profile_model").is_empty() { "None".into() } else { text(cfg, "profile_model") }),
            ("Memory budget", budget),
            ("Last reply measurements", text(diag, "telemetry")),
        ];
        if boolean(cfg, "export_pending") {
            details.push((
                "Pending export",
                format!("{} · {} bytes · {}", text(cfg, "export_name"), number(cfg, "export_bytes"), text(cfg, "export_phase")),
            ));
        }
        return card(
            "Configuration",
            &details,
            vec![call("Export configuration snapshot", "system.export_configuration", &[])],
        );
    }

    if pg == "diagnostics" {
        let recent_lines = array(diag, "recent")
            .iter()

            .map(|r| {
                format!(
                    "{} · {} · {} ms · {} bytes",
                    text(r, "outcome"),
                    text(r, "phase"),
                    number(r, "elapsed_ms"),
                    number(r, "received_bytes")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let observed = format!(
            "Last {} requests · {} errors · {} cancelled\nError rate (excl. cancelled): {}\nLast elapsed: {} ms · First byte: {} ms · First text: {} ms\nReceived: {} bytes · Sent: {} bytes",
            number(diag, "total_requests"),
            number(diag, "errors"),
            number(diag, "cancelled"),
            text(diag, "error_rate"),
            number(diag, "last_elapsed_ms"),
            number(diag, "last_first_byte_ms"),
            number(diag, "last_first_text_ms"),
            number(diag, "last_received_bytes"),
            number(diag, "last_sent_bytes"),
        );
        let details = vec![
            ("Estimated tokens/s", format!("{}\n{}", text(diag, "local_rate"), text(diag, "local_rate_method"))),
            ("Device observations", observed),
            ("Provider telemetry", text(diag, "telemetry")),
            ("Recent request flow", if recent_lines.is_empty() { "No requests recorded yet".into() } else { recent_lines }),
        ];
        return card("Diagnostics", &details, vec![]);
    }

    if pg == "capabilities" {
        let details = vec![
            ("Investigation", text(cap, "investigation")),
            ("Current capabilities", text(cap, "summary")),
        ];
        return card("Capabilities", &details, vec![]);
    }

    // Top-level System screen.
    let policy = get(res, "policy");
    let policy_mode = {
        let m = text(policy, "mode");
        if m.is_empty() {
            if boolean(res, "performance") { "Performance".into() } else { "Standard".into() }
        } else {
            m
        }
    };
    let updates_label = if boolean(upd, "auto_updates") {
        let st_txt = text(upd, "status");
        if st_txt.is_empty() { "On".into() } else { format!("On · {st_txt}") }
    } else {
        "Off".into()
    };
    let diag_summary = format!(
        "{} requests · {} errors · {}",
        number(diag, "total_requests"),
        number(diag, "errors"),
        text(diag, "local_rate")
    );
    let mut fields = vec![
        field_ui("theme", "Theme & appearance", &format!("{} · {} · {}%", text(app, "theme"), text(app, "font"), number(app, "scale")), "readonly"),
        field_ui("resources", "Resources & mode", &format!("{policy_mode} · {}% limit · {}", number(res, "percent"), text(res, "capability_mode")), "readonly"),
        field_ui("updates", "Automatic updates", &updates_label, "readonly"),
        field_ui("diagnostics", "Diagnostics", &diag_summary, "readonly"),
    ];
    let notice = text(sc.data, "notice");
    if !notice.is_empty() {
        fields.push(field_ui("notice", "Status", &notice, "readonly"));
    }

    let next_theme = if text(app, "theme") == "dark" { "light" } else { "dark" };
    let next_theme_label = if next_theme == "light" { "Switch to light theme" } else { "Switch to dark theme" };
    let mut rows = vec![
        view("Appearance", "system", "appearance", ""),
        call(next_theme_label, "system.set_theme", &[("theme", next_theme)]),
        view("Resources and mode", "system", "resources", ""),
        call(
            if boolean(upd, "auto_updates") { "Turn off automatic updates" } else { "Turn on automatic updates" },
            "system.toggle_auto_updates",
            &[],
        ),
        view("Configuration and export", "system", "configuration", ""),
        view("Diagnostics", "system", "diagnostics", ""),
        view("Capabilities", "system", "capabilities", ""),
    ];
    if boolean(cap, "android_direct_ui") {
        rows.push(call("On-device phone control settings", "system.open_direct_ui_settings", &[]));
    }

    modal("System", fields, rows)
}

pub(super) static AREA: Area = Area {
    id: "system",
    title: "System",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::coverage_tests::fresh_state;

    #[test]
    fn theme_and_appearance_preview_save_reset() {
        let mut st = fresh_state();

        invoke_locally(&mut st, "system.set_theme", &obj(vec![("theme", s("light"))]))
            .expect("set_theme light");
        assert_eq!(text(&st, "theme"), "light");

        invoke_locally(
            &mut st,
            "system.preview_appearance",
            &obj(vec![
                ("theme", s("dark")),
                ("background", s("solid")),
                ("font", s("serif")),
                ("scale", s("130")),
                ("accent", s("#336699")),
            ]),
        )
        .expect("preview_appearance");
        assert_ne!(get(&st, "appearance_preview"), &Null);
        assert_eq!(text(get(&st, "appearance_preview"), "font"), "serif");

        invoke_locally(
            &mut st,
            "system.save_appearance",
            &obj(vec![
                ("theme", s("dark")),
                ("background", s("solid")),
                ("font", s("serif")),
                ("scale", s("130")),
                ("accent", s("#336699")),
            ]),
        )
        .expect("save_appearance");
        assert_eq!(get(&st, "appearance_preview"), &Null);
        assert_eq!(text(get(&st, "appearance"), "font"), "serif");
        assert_eq!(number(get(&st, "appearance"), "scale"), 130);
        assert_eq!(text(get(&st, "appearance"), "accent"), "#336699");

        invoke_locally(&mut st, "system.reset_appearance", &obj(vec![]))
            .expect("reset_appearance");
        assert_eq!(get(&st, "appearance"), &Null);
        assert_eq!(text(&st, "theme"), "dark");
    }

    #[test]
    fn resources_updates_export_and_direct_ui() {
        let mut st = fresh_state();

        let (_, res_effs) = invoke_locally(
            &mut st,
            "system.save_resources",
            &obj(vec![
                ("performance", Bool(true)),
                ("percent", Num("80".into())),
                ("local", Bool(true)),
                ("fallback", Bool(true)),
            ]),
        )
        .expect("save_resources");
        assert!(res_effs.iter().any(|e| text(e, "kind") == "gateway_stop"));
        assert_eq!(text(&st, "capability_mode"), "local");
        assert!(boolean(get(&st, "resources"), "performance"));
        assert_eq!(number(get(&st, "resources"), "percent"), 80);

        let before = boolean(&st, "auto_updates");
        invoke_locally(&mut st, "system.toggle_auto_updates", &obj(vec![]))
            .expect("toggle_auto_updates");
        assert_eq!(boolean(&st, "auto_updates"), !before);

        let (_, exp_effs) = invoke_locally(&mut st, "system.export_configuration", &obj(vec![]))
            .expect("export_configuration");
        assert!(exp_effs.iter().any(|e| text(e, "kind") == "document_export"));

        #[cfg(target_os = "android")]
        {
            let (_, ui_effs) = invoke_locally(&mut st, "system.open_direct_ui_settings", &obj(vec![]))
                .expect("direct_ui_settings");
            assert!(ui_effs.iter().any(|e| text(e, "kind") == "direct_ui_settings"));
        }
        #[cfg(not(target_os = "android"))]
        {
            let (out, _) = invoke_locally(&mut st, "system.open_direct_ui_settings", &obj(vec![]))
                .expect("direct_ui_settings dispatch");
            assert!(boolean(&out, "error"), "expected Unknown action error on non-Android");
        }
    }

    #[test]
    fn scope_enforcement_and_no_secret_leak() {
        let mut st = fresh_state();
        put(
            &mut st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("P")),
                ("endpoint", s("https://api.example.com/v1?api_key=SECRET-QUERY-42")),
                ("model", s("m")),
                ("key", s("SECRET-SYS-42")),
            ])]),
        );
        put(&mut st, "gateway", obj(vec![("token", s("SECRET-GW-42"))]));
        let proj = project(&st).string();
        assert!(!proj.contains("SECRET-SYS-42"));
        assert!(!proj.contains("SECRET-QUERY-42"));
        assert!(!proj.contains("SECRET-GW-42"));

        // Verify all sub-pages render cleanly.
        let cat = catalog(&st);
        let area_cat = array(&cat, "areas")
            .into_iter()
            .find(|a| text(a, "id") == "system")
            .unwrap();
        let data = project(&st);
        for pg in [
            "",
            "appearance",
            "appearance_save",
            "appearance_preview",
            "resources",
            "configuration",
            "diagnostics",
            "capabilities",
        ] {
            let ui = screen(&Screen {
                data: &data,
                catalog: &area_cat,
                view: &obj(vec![("page", s(pg)), ("record", s(""))]),
            });
            assert_ne!(get(&ui, "title"), &Null, "page {pg} missing title");
        }

        // Configure command must fail under Operate scope.
        let res = invoke(
            &mut st,
            Scope::Operate,
            "system.save_resources",
            &obj(vec![("performance", Bool(false))]),
            &mut |_, _, _| Ok(Null),
        );
        assert!(res.is_err());
    }
}
