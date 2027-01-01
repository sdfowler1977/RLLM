//! Remote control for RLLM voice, local media files/artifacts, page/URL
//! captures, wallpaper, and read-only app observations.
use super::*;

const MAX_LIST: usize = 500;
const MAX_FIELD_BYTES: usize = 64 * 1024;
const APPS_PAGE_SIZE: usize = 20;

fn scalar(v: &Json, key: &str) -> String {
    match get(v, key) {
        Str(t) | Num(t) => t.clone(),
        Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn bound_text(value: &str) -> (String, bool) {
    if value.len() <= MAX_FIELD_BYTES {
        return (value.to_string(), false);
    }
    let end = value.floor_char_boundary(MAX_FIELD_BYTES);
    (value[..end].to_string(), true)
}

fn list_local_media_files(st: &Json) -> Vec<(String, u64)> {
    let root = text(st, "approval_root");
    if root.is_empty() {
        return vec![];
    }
    let dir = Path::new(&root).join("service-files");
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return vec![];
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return vec![];
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return vec![];
    };
    let mut rows = Vec::new();
    for entry in entries.take(MAX_LIST + 1).flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        if let Ok(m) = fs::symlink_metadata(entry.path()) {
            if m.is_file() && !m.file_type().is_symlink() {
                rows.push((name, m.len()));
            }
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

fn local_file_options(st: &Json) -> Vec<(String, String)> {
    list_local_media_files(st)
        .into_iter()
        .take(MAX_LIST)
        .map(|(name, bytes)| (name.clone(), format!("{name} ({bytes} bytes)")))
        .collect()
}

fn artifact_index_options(st: &Json) -> Vec<(String, String)> {
    array(&chat(st), "service_artifacts")
        .iter()
        .enumerate()
        .take(MAX_LIST)
        .map(|(i, a)| {
            let name = text(a, "name");
            let kind = text(a, "kind");
            let label = if name.is_empty() {
                format!("Artifact #{} ({kind})", i + 1)
            } else {
                format!("{name} · {kind}")
            };
            (i.to_string(), label)
        })
        .collect()
}

fn app_package_options(st: &Json) -> Vec<(String, String)> {
    array(st, "apps_catalog")
        .iter()
        .take(MAX_LIST)
        .map(|e| {
            let pkg = text(e, "package");
            let lbl = text(e, "label");
            let label = if lbl.is_empty() {
                pkg.clone()
            } else {
                format!("{lbl} ({pkg})")
            };
            (pkg, label)
        })
        .collect()
}

fn usage_window_options(_st: &Json) -> Vec<(String, String)> {
    vec![
        ("day".into(), "Last 24 hours".into()),
        ("week".into(), "Last 7 days".into()),
    ]
}

fn voice_inputs_from(params: &Json) -> Json {
    let mut o = obj(vec![]);
    for (param, field) in [
        ("silence_ms", "voice_silence_ms"),
        ("threshold", "voice_threshold"),
        ("max_seconds", "voice_max_seconds"),
    ] {
        let v = scalar(params, param);
        if !v.is_empty() {
            put(&mut o, field, s(&v));
        }
    }
    for (param, field) in [
        ("background", "voice_background"),
        ("interruption", "voice_interruption"),
    ] {
        if get(params, param) != &Null {
            put(&mut o, field, Bool(boolean(params, param)));
        }
    }
    for key in ["voice_prompt", "role_prompt"] {
        if get(params, key) != &Null {
            put(&mut o, key, s(&text(params, key)));
        }
    }
    o
}

// ------------------------------------------------------------------- plans

fn plan_voice_settings_save(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![
        bare("voice_settings"),
        step("voice_settings_save", voice_inputs_from(params)),
    ])
}

fn plan_voice_permissions(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("voice_settings"), bare("voice_permissions")])
}

fn plan_voice_enable(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let open_mic = boolean(params, "open_microphone");
    let review = if open_mic {
        "voice_open_review"
    } else {
        "voice_review"
    };
    let mut inputs = voice_inputs_from(params);
    put(&mut inputs, "voice_open", Bool(open_mic));
    Ok(vec![bare(review), step("voice_consent", inputs)])
}

fn plan_voice_listen(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("voice_listen")])
}

fn plan_voice_record(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("voice_record")])
}

fn plan_voice_transcribe(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("voice_transcribe")])
}

fn plan_voice_speak(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("voice_speak")])
}

fn plan_voice_stop(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("voice_stop")])
}

fn plan_playback_stop(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_playback_stop")])
}

fn plan_record_stop(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_record_stop")])
}

fn plan_pick_input(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_pick")])
}

fn plan_clear_input(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_clear_input")])
}

fn plan_attach_input(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_attach_input")])
}

fn plan_attach_output(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_attach_output")])
}

fn plan_select_artifact(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let idx = scalar(params, "artifact_index");
    Ok(vec![bare(&format!("media_artifact:{idx}"))])
}

fn plan_preview_artifact(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_preview")])
}

fn plan_export_artifact(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("media_export")])
}

fn plan_file_export(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let name = text(params, "id");
    Ok(vec![bare(&format!("media_file:{name}")), bare("media_file_export")])
}

fn plan_file_remove(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let name = text(params, "id");
    Ok(vec![
        bare(&format!("media_file:{name}")),
        bare("media_file_remove"),
        bare("media_file_remove_confirm"),
    ])
}

fn plan_wallpaper_set(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let raw = text(params, "file");
    let is_win_abs = raw.len() >= 3 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' && (raw.as_bytes()[2] == 92 || raw.as_bytes()[2] == b'/');
    let uri = if raw.starts_with("file:///") || raw.starts_with("content://") {
        raw
    } else if raw.starts_with('/') {
        format!("file://{raw}")
    } else if is_win_abs {
        format!("file:///{}", raw.replace(char::from(92), "/"))
    } else {
        return Err("Wallpaper file must be an uploaded host path or file:/// / content:// URI".into());
    };
    Ok(vec![step("wallpaper_result", obj(vec![("uri", s(&uri))]))])
}

fn plan_wallpaper_pick(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("wallpaper_choose")])
}

fn plan_capture_file(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut inputs = obj(vec![
        ("path", s(&text(params, "path"))),
        ("output", s(&text(params, "output"))),
    ]);
    let font = text(params, "font");
    if !font.is_empty() {
        put(&mut inputs, "font", s(&font));
    }
    for dim in ["width", "height"] {
        let v = scalar(params, dim);
        if !v.is_empty() {
            put(&mut inputs, dim, s(&v));
        }
    }
    put(&mut inputs, "capture_scripts", Bool(boolean(params, "capture_scripts")));
    Ok(vec![bare("investigation"), step("capture_file", inputs)])
}

fn plan_capture_url(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let mut inputs = obj(vec![
        ("url", s(&text(params, "url"))),
        ("output", s(&text(params, "output"))),
    ]);
    let font = text(params, "font");
    if !font.is_empty() {
        put(&mut inputs, "font", s(&font));
    }
    for dim in ["width", "height"] {
        let v = scalar(params, dim);
        if !v.is_empty() {
            put(&mut inputs, dim, s(&v));
        }
    }
    put(&mut inputs, "capture_resources", Bool(boolean(params, "capture_resources")));
    put(&mut inputs, "capture_scripts", Bool(boolean(params, "capture_scripts")));
    Ok(vec![bare("investigation"), step("capture_url", inputs)])
}

fn plan_apps_toggle(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare(if boolean(params, "enabled") {
        "apps_enable"
    } else {
        "apps_disable"
    })])
}

fn plan_apps_catalog(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("apps_catalog")])
}

fn plan_app_select(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let pkg = text(params, "id");
    Ok(vec![bare(&format!("app_pick:{pkg}"))])
}

fn plan_app_details(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let pkg = text(params, "id");
    Ok(vec![bare(&format!("app_pick:{pkg}")), bare("apps_refresh")])
}

fn plan_app_exclusion(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let pkg = text(params, "id");
    let act = if boolean(params, "exclude") {
        "apps_exclude"
    } else {
        "apps_include"
    };
    Ok(vec![bare(&format!("app_pick:{pkg}")), bare(act)])
}

fn plan_apps_usage_toggle(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare(if boolean(params, "enabled") {
        "apps_usage_enable"
    } else {
        "apps_usage_disable"
    })])
}

fn plan_apps_usage_settings(_st: &Json, _params: &Json) -> Result<Vec<Step>> {
    Ok(vec![bare("apps_usage_settings")])
}

fn plan_app_usage(_st: &Json, params: &Json) -> Result<Vec<Step>> {
    let pkg = text(params, "id");
    let act = if text(params, "window") == "week" {
        "apps_usage_week"
    } else {
        "apps_usage_day"
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_700_000_000_000);
    Ok(vec![
        bare(&format!("app_pick:{pkg}")),
        step(act, obj(vec![("usage_now_ms", s(&now_ms.to_string()))])),
    ])
}

// ---------------------------------------------------------------- commands

static VOICE_SETTINGS_PARAMS: &[Param] = &[
    Param { key: "silence_ms", label: "Pause before sending speech (ms)", kind: Kind::Number(300, 3000), required: false },
    Param { key: "threshold", label: "Microphone activity threshold", kind: Kind::Number(100, 5000), required: false },
    Param { key: "max_seconds", label: "Maximum utterance length (s)", kind: Kind::Number(5, 30), required: false },
    Param { key: "background", label: "Offer background voice in next review", kind: Kind::Check, required: false },
    Param { key: "interruption", label: "Offer spoken interruption in next review", kind: Kind::Check, required: false },
    Param { key: "voice_prompt", label: "Full-duplex voice prompt (optional)", kind: Kind::Text, required: false },
    Param { key: "role_prompt", label: "Full-duplex role prompt (optional)", kind: Kind::Multiline, required: false },
];

static VOICE_ENABLE_PARAMS: &[Param] = &[
    Param { key: "open_microphone", label: "Keep listening between replies", kind: Kind::Check, required: true },
    Param { key: "background", label: "Continue voice outside the app", kind: Kind::Check, required: false },
    Param { key: "interruption", label: "Interrupt replies by speaking", kind: Kind::Check, required: false },
    Param { key: "silence_ms", label: "Pause before sending speech (ms)", kind: Kind::Number(300, 3000), required: false },
    Param { key: "threshold", label: "Microphone activity threshold", kind: Kind::Number(100, 5000), required: false },
    Param { key: "max_seconds", label: "Maximum utterance length (s)", kind: Kind::Number(5, 30), required: false },
    Param { key: "voice_prompt", label: "Full-duplex voice prompt (optional)", kind: Kind::Text, required: false },
    Param { key: "role_prompt", label: "Full-duplex role prompt (optional)", kind: Kind::Multiline, required: false },
];

static SELECT_ARTIFACT_PARAMS: &[Param] = &[
    Param { key: "artifact_index", label: "Conversation artifact", kind: Kind::Choice(artifact_index_options), required: true },
];

static LOCAL_FILE_PARAMS: &[Param] = &[
    Param { key: "id", label: "Local media file", kind: Kind::Choice(local_file_options), required: true },
];

static WALLPAPER_SET_PARAMS: &[Param] = &[
    Param { key: "file", label: "Background image", kind: Kind::File, required: true },
];

static CAPTURE_FILE_PARAMS: &[Param] = &[
    Param { key: "path", label: "Workspace HTML file path", kind: Kind::Path, required: true },
    Param { key: "output", label: "New workspace PNG filename", kind: Kind::Text, required: true },
    Param { key: "font", label: "Workspace TrueType font (optional)", kind: Kind::Path, required: false },
    Param { key: "width", label: "Viewport width (px)", kind: Kind::Number(1, 2048), required: false },
    Param { key: "height", label: "Viewport height (px)", kind: Kind::Number(1, 2048), required: false },
    Param { key: "capture_scripts", label: "Evaluate inline scripts", kind: Kind::Check, required: false },
];

static CAPTURE_URL_PARAMS: &[Param] = &[
    Param { key: "url", label: "Page URL (http:// or https://)", kind: Kind::Text, required: true },
    Param { key: "output", label: "New workspace PNG filename", kind: Kind::Text, required: true },
    Param { key: "font", label: "Workspace TrueType font (optional)", kind: Kind::Path, required: false },
    Param { key: "width", label: "Viewport width (px)", kind: Kind::Number(1, 2048), required: false },
    Param { key: "height", label: "Viewport height (px)", kind: Kind::Number(1, 2048), required: false },
    Param { key: "capture_resources", label: "Fetch same-origin CSS/PNG resources", kind: Kind::Check, required: false },
    Param { key: "capture_scripts", label: "Evaluate inline scripts", kind: Kind::Check, required: false },
];

static ENABLE_TOGGLE_PARAMS: &[Param] = &[
    Param { key: "enabled", label: "Enabled", kind: Kind::Check, required: true },
];

static APP_PICK_PARAMS: &[Param] = &[
    Param { key: "id", label: "App package", kind: Kind::Choice(app_package_options), required: true },
];

static APP_EXCLUSION_PARAMS: &[Param] = &[
    Param { key: "id", label: "App package", kind: Kind::Choice(app_package_options), required: true },
    Param { key: "exclude", label: "Exclude from detail & usage reads", kind: Kind::Check, required: true },
];

static APP_USAGE_PARAMS: &[Param] = &[
    Param { key: "id", label: "App package", kind: Kind::Choice(app_package_options), required: true },
    Param { key: "window", label: "Rolling window", kind: Kind::Choice(usage_window_options), required: true },
];

static COMMANDS: &[Command] = &[
    Command {
        id: "media.voice_settings_save",
        title: "Save voice & microphone settings",
        scope: Scope::Configure,
        params: VOICE_SETTINGS_PARAMS,
        plan: plan_voice_settings_save,
        covers: &["voice_settings", "voice_settings_save"],
    },
    Command {
        id: "media.voice_permissions",
        title: "Open microphone permissions",
        scope: Scope::Configure,
        params: &[],
        plan: plan_voice_permissions,
        covers: &["voice_settings", "voice_permissions"],
    },
    Command {
        id: "media.voice_enable",
        title: "Enable voice conversation",
        scope: Scope::Operate,
        params: VOICE_ENABLE_PARAMS,
        plan: plan_voice_enable,
        covers: &["voice_review", "voice_open_review", "voice_consent"],
    },
    Command {
        id: "media.voice_listen",
        title: "Resume microphone listening",
        scope: Scope::Operate,
        params: &[],
        plan: plan_voice_listen,
        covers: &["voice_listen"],
    },
    Command {
        id: "media.voice_record",
        title: "Record audio on host",
        scope: Scope::Operate,
        params: &[],
        plan: plan_voice_record,
        covers: &["voice_record", "media_record"],
    },
    Command {
        id: "media.voice_transcribe",
        title: "Transcribe selected audio",
        scope: Scope::Operate,
        params: &[],
        plan: plan_voice_transcribe,
        covers: &["voice_transcribe"],
    },
    Command {
        id: "media.voice_speak",
        title: "Speak last assistant reply",
        scope: Scope::Operate,
        params: &[],
        plan: plan_voice_speak,
        covers: &["voice_speak"],
    },
    Command {
        id: "media.voice_stop",
        title: "Stop voice session",
        scope: Scope::Operate,
        params: &[],
        plan: plan_voice_stop,
        covers: &["voice_stop"],
    },
    Command {
        id: "media.playback_stop",
        title: "Stop media playback",
        scope: Scope::Operate,
        params: &[],
        plan: plan_playback_stop,
        covers: &["media_playback_stop"],
    },
    Command {
        id: "media.record_stop",
        title: "Finish audio recording",
        scope: Scope::Operate,
        params: &[],
        plan: plan_record_stop,
        covers: &["media_record_stop"],
    },
    Command {
        id: "media.pick_input",
        title: "Choose input media file on host",
        scope: Scope::Operate,
        params: &[],
        plan: plan_pick_input,
        covers: &["media_pick"],
    },
    Command {
        id: "media.clear_input",
        title: "Deselect local input media",
        scope: Scope::Operate,
        params: &[],
        plan: plan_clear_input,
        covers: &["media_clear_input"],
    },
    Command {
        id: "media.attach_input",
        title: "Attach selected image to draft",
        scope: Scope::Operate,
        params: &[],
        plan: plan_attach_input,
        covers: &["media_attach_input"],
    },
    Command {
        id: "media.attach_output",
        title: "Attach returned image to draft",
        scope: Scope::Operate,
        params: &[],
        plan: plan_attach_output,
        covers: &["media_attach_output"],
    },
    Command {
        id: "media.select_artifact",
        title: "Select conversation artifact",
        scope: Scope::Operate,
        params: SELECT_ARTIFACT_PARAMS,
        plan: plan_select_artifact,
        covers: &["media_artifact:*", "media_*"],
    },
    Command {
        id: "media.preview_artifact",
        title: "Preview returned media on host",
        scope: Scope::Read,
        params: &[],
        plan: plan_preview_artifact,
        covers: &["media_preview"],
    },
    Command {
        id: "media.export_artifact",
        title: "Export returned media file",
        scope: Scope::Operate,
        params: &[],
        plan: plan_export_artifact,
        covers: &["media_export"],
    },
    Command {
        id: "media.file_export",
        title: "Export local media file",
        scope: Scope::Operate,
        params: LOCAL_FILE_PARAMS,
        plan: plan_file_export,
        covers: &["media_file:*", "media_file_export"],
    },
    Command {
        id: "media.file_remove",
        title: "Permanently remove local media file",
        scope: Scope::Admin,
        params: LOCAL_FILE_PARAMS,
        plan: plan_file_remove,
        covers: &["media_file:*", "media_file_remove", "media_file_remove_confirm"],
    },
    Command {
        id: "media.wallpaper_set",
        title: "Set background wallpaper image",
        scope: Scope::Configure,
        params: WALLPAPER_SET_PARAMS,
        plan: plan_wallpaper_set,
        covers: &["wallpaper_result"],
    },
    Command {
        id: "media.wallpaper_pick",
        title: "Choose wallpaper on host",
        scope: Scope::Configure,
        params: &[],
        plan: plan_wallpaper_pick,
        covers: &["wallpaper_choose"],
    },
    Command {
        id: "media.capture_file",
        title: "Capture workspace HTML to PNG",
        scope: Scope::Operate,
        params: CAPTURE_FILE_PARAMS,
        plan: plan_capture_file,
        covers: &["capture_file"],
    },
    Command {
        id: "media.capture_url",
        title: "Capture remote URL to PNG",
        scope: Scope::Operate,
        params: CAPTURE_URL_PARAMS,
        plan: plan_capture_url,
        covers: &["capture_url"],
    },
    Command {
        id: "media.apps_toggle",
        title: "Enable or disable app inspection",
        scope: Scope::Configure,
        params: ENABLE_TOGGLE_PARAMS,
        plan: plan_apps_toggle,
        covers: &["apps_enable", "apps_disable"],
    },
    Command {
        id: "media.apps_catalog",
        title: "Read / refresh app catalog",
        scope: Scope::Read,
        params: &[],
        plan: plan_apps_catalog,
        covers: &["apps_catalog"],
    },
    Command {
        id: "media.app_select",
        title: "Select observed app",
        scope: Scope::Read,
        params: APP_PICK_PARAMS,
        plan: plan_app_select,
        covers: &["app_pick:*"],
    },
    Command {
        id: "media.app_details",
        title: "Read / refresh app details",
        scope: Scope::Read,
        params: APP_PICK_PARAMS,
        plan: plan_app_details,
        covers: &["app_pick:*", "apps_refresh"],
    },
    Command {
        id: "media.app_exclusion",
        title: "Exclude or include app observations",
        scope: Scope::Configure,
        params: APP_EXCLUSION_PARAMS,
        plan: plan_app_exclusion,
        covers: &["app_pick:*", "apps_exclude", "apps_include"],
    },
    Command {
        id: "media.apps_usage_toggle",
        title: "Enable or disable app usage reads",
        scope: Scope::Configure,
        params: ENABLE_TOGGLE_PARAMS,
        plan: plan_apps_usage_toggle,
        covers: &["apps_usage_enable", "apps_usage_disable"],
    },
    Command {
        id: "media.apps_usage_settings",
        title: "Open Android usage access settings",
        scope: Scope::Configure,
        params: &[],
        plan: plan_apps_usage_settings,
        covers: &["apps_usage_settings"],
    },
    Command {
        id: "media.app_usage",
        title: "Read selected app usage counts",
        scope: Scope::Read,
        params: APP_USAGE_PARAMS,
        plan: plan_app_usage,
        covers: &["app_pick:*", "apps_usage_day", "apps_usage_week"],
    },
];

static VIEWS: &[&str] = &[
    "media_menu",
    "media_files",
    "apps_view",
    "apps_page:*",
];

static INTERNAL: &[(&str, &str)] = &[
    ("apps_result", "Platform callback delivering Android PackageManager / usage observation results"),
    ("capture", "UI host callback syncing current input fields"),
    ("image_result", "Platform callback delivering an image selected by the local document picker"),
    ("voice_suspend", "Platform lifecycle callback suspending active voice capture"),
    ("media_input_result", "Platform callback delivering a captured or selected local media file"),
    ("media_input_cancel", "Platform callback reporting cancelled media selection or capture"),
    ("media_input_failure", "Platform callback reporting failed media selection or capture"),
    ("voice_session_stop", "Platform callback stopping the voice foreground service session"),
    ("voice_route_lost", "Platform callback reporting lost audio route or focus"),
    ("voice_audio_start", "Platform callback reporting active microphone capture start"),
    ("voice_audio_result", "Platform callback delivering a completed voice utterance receipt"),
    ("voice_audio_failure", "Platform callback reporting microphone capture failure"),
    ("voice_playback_start", "Platform callback reporting speech playback start"),
    ("voice_playback_result", "Platform callback reporting speech playback completion"),
    ("voice_interrupt", "Platform callback requesting immediate listen during playback"),
    ("voice_watch_start", "Platform callback reporting active interruption microphone"),
    ("voice_watch_onset", "Platform callback reporting detected speech onset during playback"),
    ("voice_watch_unavailable", "Platform callback reporting unavailable echo-controlled interruption"),
];

// -------------------------------------------------------------- projection

fn project(st: &Json) -> Json {
    let voice_cfg = voice::settings(st);
    let (v_prompt, v_trunc) = bound_text(&text(&voice_cfg, "voice_prompt"));
    let (r_prompt, r_trunc) = bound_text(&text(&voice_cfg, "role_prompt"));
    let mut voice_settings_proj = obj(vec![
        ("silence_ms", Num(number(&voice_cfg, "silence_ms").to_string())),
        ("threshold", Num(number(&voice_cfg, "threshold").to_string())),
        ("max_seconds", Num(number(&voice_cfg, "max_seconds").to_string())),
        ("background", Bool(boolean(&voice_cfg, "background"))),
        ("interruption", Bool(boolean(&voice_cfg, "interruption"))),
        ("voice_prompt", s(&v_prompt)),
        ("role_prompt", s(&r_prompt)),
    ]);
    if v_trunc || r_trunc {
        put(&mut voice_settings_proj, "truncated", Bool(true));
    }

    let media_input = if get(st, "media_input") == &Null {
        Null
    } else {
        pick(get(st, "media_input"), &["name", "path", "mime", "kind", "bytes", "sha256", "route", "validation"])
    };
    let service_artifact = if get(st, "service_artifact") == &Null {
        Null
    } else {
        pick(get(st, "service_artifact"), &["name", "path", "mime", "kind", "bytes", "sha256", "route", "validation"])
    };

    let raw_artifacts = array(&chat(st), "service_artifacts");
    let artifacts: Vec<Json> = raw_artifacts
        .iter()
        .enumerate()
        .take(MAX_LIST)
        .map(|(i, a)| {
            let mut item = pick(a, &["name", "path", "mime", "kind", "bytes"]);
            put(&mut item, "index", Num(i.to_string()));
            item
        })
        .collect();

    let raw_files = list_local_media_files(st);
    let files: Vec<Json> = raw_files
        .iter()
        .take(MAX_LIST)
        .map(|(name, bytes)| obj(vec![("name", s(name)), ("bytes", Num(bytes.to_string()))]))
        .collect();

    let apps_enabled = get(st, "apps_enabled") != &Bool(false);
    let raw_apps = array(st, "apps_catalog");
    let excluded = array(st, "apps_excluded");
    let apps: Vec<Json> = raw_apps
        .iter()
        .take(MAX_LIST)
        .map(|e| {
            let pkg = text(e, "package");
            let is_excl = excluded.iter().any(|x| x == &s(&pkg));
            obj(vec![
                ("package", s(&pkg)),
                ("label", s(&text(e, "label"))),
                ("system", Bool(boolean(e, "system"))),
                ("excluded", Bool(is_excl)),
            ])
        })
        .collect();

    let apps_details = if get(st, "apps_details") == &Null {
        Null
    } else {
        redact(get(st, "apps_details"))
    };
    let apps_usage = if get(st, "apps_usage") == &Null {
        Null
    } else {
        redact(get(st, "apps_usage"))
    };

    let appearance = get(st, "appearance");
    obj(vec![
        ("busy", Bool(boolean(st, "busy"))),
        ("notice", s(&text(st, "notice"))),
        ("notice_error", Bool(boolean(st, "notice_error"))),
        ("recording_active", Bool(boolean(get(st, "media_expected"), "recording"))),
        ("capture_pending", Bool(get(st, "media_expected") != &Null)),
        ("voice_authorized", Bool(voice::authorized(st))),
        ("voice_status", voice::status(st)),
        ("voice_settings", voice_settings_proj),
        ("media_input", media_input),
        ("service_artifact", service_artifact),
        ("artifacts_total", Num(raw_artifacts.len().to_string())),
        ("artifacts", Arr(artifacts)),
        ("files_total", Num(raw_files.len().to_string())),
        ("files", Arr(files)),
        ("wallpaper", s(&text(appearance, "wallpaper"))),
        ("background_mode", s(&text(appearance, "background"))),
        ("apps_enabled", Bool(apps_enabled)),
        ("apps_usage_enabled", Bool(boolean(st, "apps_usage_enabled"))),
        ("apps_selected", s(&text(st, "apps_selected"))),
        ("apps_total", Num(raw_apps.len().to_string())),
        ("apps", Arr(apps)),
        ("apps_details", apps_details),
        ("apps_usage", apps_usage),
    ])
}

// ----------------------------------------------------------------- screen

fn parse_offset(raw: &str) -> usize {
    raw.parse::<usize>().unwrap_or(0)
}

fn voice_screen(sc: &Screen) -> Json {
    let authorized = boolean(sc.data, "voice_authorized");
    let status = get(sc.data, "voice_status");
    let phase = if status == &Null {
        if authorized {
            "Manual voice enabled".into()
        } else {
            "Off".into()
        }
    } else {
        text(status, "label")
    };
    let details = vec![
        ("Session", phase),
        (
            "Silence timeout",
            format!("{} ms", scalar(get(sc.data, "voice_settings"), "silence_ms")),
        ),
        (
            "Activity threshold",
            scalar(get(sc.data, "voice_settings"), "threshold"),
        ),
        (
            "Max utterance",
            format!("{} s", scalar(get(sc.data, "voice_settings"), "max_seconds")),
        ),
    ];
    card(
        "Voice & microphone",
        &details,
        vec![
            view("Microphone settings", "media", "voice_settings", ""),
            form_button("Enable voice conversation", "media.voice_enable", &[("open_microphone", "true")]),
            call("Resume microphone", "media.voice_listen", &[]),
            call("Record audio", "media.voice_record", &[]),
            call("Finish recording", "media.record_stop", &[]),
            call("Transcribe selected audio", "media.voice_transcribe", &[]),
            call("Speak last reply", "media.voice_speak", &[]),
            call("Stop voice", "media.voice_stop", &[]),
            call("Stop playback", "media.playback_stop", &[]),
            call("Microphone permissions", "media.voice_permissions", &[]),
        ],
    )
}

fn files_screen(sc: &Screen) -> Json {
    let mut rows = vec![
        call("Choose input file on host", "media.pick_input", &[]),
        call("Deselect input", "media.clear_input", &[]),
    ];
    if text(get(sc.data, "media_input"), "kind") == "image" {
        rows.push(call("Attach selected image to draft", "media.attach_input", &[]));
    }
    if get(sc.data, "service_artifact") != &Null {
        if text(get(sc.data, "service_artifact"), "kind") == "image" {
            rows.push(call("Attach returned image to draft", "media.attach_output", &[]));
        }
        rows.push(call("Preview returned media", "media.preview_artifact", &[]));
        rows.push(call("Export returned file", "media.export_artifact", &[]));
    }
    for f in array(sc.data, "files") {
        let name = text(&f, "name");
        let label = format!("{name} · {} bytes", scalar(&f, "bytes"));
        rows.push(view(&label, "media", "file", &name));
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(&format!("Local media files ({})", number(sc.data, "files_total")), rows)
}

fn file_detail_screen(sc: &Screen, name: &str) -> Json {
    let Some(f) = array(sc.data, "files").into_iter().find(|f| text(f, "name") == name) else {
        return card("Local media file", &[("Status", "File not found".into())], vec![]);
    };
    card(
        name,
        &[
            ("Filename", name.to_string()),
            ("Size", format!("{} bytes", scalar(&f, "bytes"))),
        ],
        vec![
            call("Export file", "media.file_export", &[("id", name)]),
            call("Permanently remove file", "media.file_remove", &[("id", name)]),
        ],
    )
}

fn apps_list_screen(sc: &Screen, offset: usize) -> Json {
    let enabled = boolean(sc.data, "apps_enabled");
    let usage_enabled = boolean(sc.data, "apps_usage_enabled");
    let mut rows = vec![call(
        if enabled {
            "Disable app inspection"
        } else {
            "Enable app inspection"
        },
        "media.apps_toggle",
        &[("enabled", if enabled { "false" } else { "true" })],
    )];
    if enabled {
        rows.push(call("Read / refresh app catalog", "media.apps_catalog", &[]));
        rows.push(call(
            if usage_enabled {
                "Disable usage observations"
            } else {
                "Enable usage observations"
            },
            "media.apps_usage_toggle",
            &[("enabled", if usage_enabled { "false" } else { "true" })],
        ));
        rows.push(call("Android usage access settings", "media.apps_usage_settings", &[]));
        let apps = array(sc.data, "apps");
        for a in apps.iter().skip(offset).take(APPS_PAGE_SIZE) {
            let pkg = text(a, "package");
            let lbl = text(a, "label");
            let excl = if boolean(a, "excluded") { " · excluded" } else { "" };
            let title = if lbl.is_empty() {
                format!("{pkg}{excl}")
            } else {
                format!("{lbl} ({pkg}){excl}")
            };
            rows.push(view(&title, "media", "app", &pkg));
        }
        if offset > 0 {
            rows.push(view(
                "Previous apps",
                "media",
                "apps",
                &offset.saturating_sub(APPS_PAGE_SIZE).to_string(),
            ));
        }
        if offset + APPS_PAGE_SIZE < apps.len() {
            rows.push(view(
                "More apps",
                "media",
                "apps",
                &(offset + APPS_PAGE_SIZE).to_string(),
            ));
        }
    }
    rows.push(rc_button("Back", "rc_back"));
    pills(&format!("App inspection ({})", number(sc.data, "apps_total")), rows)
}

fn app_detail_screen(sc: &Screen, pkg: &str) -> Json {
    let app = array(sc.data, "apps")
        .into_iter()
        .find(|a| text(a, "package") == pkg)
        .unwrap_or(Null);
    let excluded = boolean(&app, "excluded");
    let mut details = vec![
        ("Package", pkg.to_string()),
        ("Label", text(&app, "label")),
        ("System app", if boolean(&app, "system") { "Yes".into() } else { "No".into() }),
        ("Excluded", if excluded { "Yes".into() } else { "No".into() }),
    ];
    let det = get(sc.data, "apps_details");
    if text(det, "package") == pkg {
        details.push((
            "Version",
            format!("{} ({})", text(det, "version"), text(det, "version_code")),
        ));
        details.push(("UID", scalar(det, "uid")));
        details.push(("Permissions", array(det, "permissions").len().to_string()));
    }
    let usage = get(sc.data, "apps_usage");
    if text(usage, "package") == pkg {
        details.push((
            "Usage counts",
            format!(
                "resumed {} · paused {} · svc start {} · svc stop {}",
                scalar(usage, "resumed"),
                scalar(usage, "paused"),
                scalar(usage, "service_started"),
                scalar(usage, "service_stopped")
            ),
        ));
    }
    let mut actions = vec![
        call(
            if excluded {
                "Include in observations"
            } else {
                "Exclude from observations"
            },
            "media.app_exclusion",
            &[("id", pkg), ("exclude", if excluded { "false" } else { "true" })],
        ),
    ];
    if !excluded {
        actions.push(call("Read / refresh details", "media.app_details", &[("id", pkg)]));
        if boolean(sc.data, "apps_usage_enabled") {
            actions.push(call("Usage · last 24 hours", "media.app_usage", &[("id", pkg), ("window", "day")]));
            actions.push(call("Usage · last 7 days", "media.app_usage", &[("id", pkg), ("window", "week")]));
        }
    }
    card("App details", &details, actions)
}

fn screen(sc: &Screen) -> Json {
    let p = page(sc.view);
    let r = record(sc.view);
    match p.as_str() {
        "voice" => voice_screen(sc),
        "voice_settings" => form(
            sc.catalog,
            "media.voice_settings_save",
            get(sc.data, "voice_settings"),
            Some("Voice & microphone settings"),
        ),
        "files" => files_screen(sc),
        "file" => file_detail_screen(sc, &r),
        "artifacts" => {
            let mut rows = Vec::new();
            for a in array(sc.data, "artifacts") {
                let idx = scalar(&a, "index");
                let label = format!("{} · {}", text(&a, "name"), text(&a, "kind"));
                rows.push(call(&label, "media.select_artifact", &[("artifact_index", &idx)]));
            }
            rows.push(rc_button("Back", "rc_back"));
            pills("Conversation artifacts", rows)
        }
        "capture" => {
            let mut rows = command_pills(sc.catalog, &["media.capture_file", "media.capture_url"]);
            rows.push(rc_button("Back", "rc_back"));
            pills("Page capture", rows)
        }
        "wallpaper" => card(
            "Background wallpaper",
            &[
                ("Background mode", text(sc.data, "background_mode")),
                ("Current wallpaper", text(sc.data, "wallpaper")),
            ],
            vec![
                form_button("Upload wallpaper from this device", "media.wallpaper_set", &[]),
                call("Choose wallpaper on host", "media.wallpaper_pick", &[]),
            ],
        ),
        "apps" => apps_list_screen(sc, parse_offset(&r)),
        "app" => app_detail_screen(sc, &r),
        _ => {
            let mut rows = vec![
                view("Voice & microphone", "media", "voice", ""),
                view(&format!("Local media files ({})", number(sc.data, "files_total")), "media", "files", ""),
                view(&format!("Conversation artifacts ({})", number(sc.data, "artifacts_total")), "media", "artifacts", ""),
                view("Page & URL capture", "media", "capture", ""),
                view("Background wallpaper", "media", "wallpaper", ""),
                view(&format!("App inspection ({})", number(sc.data, "apps_total")), "media", "apps", "0"),
                call("Stop playback", "media.playback_stop", &[]),
            ];
            if boolean(sc.data, "recording_active") {
                rows.insert(0, call("Finish active recording", "media.record_stop", &[]));
            }
            let notice = text(sc.data, "notice");
            if notice.is_empty() {
                pills("Media & Voice", rows)
            } else {
                let mut m = modal(
                    "Media & Voice",
                    vec![field_ui("notice", "Notice", &notice, "readonly")],
                    rows,
                );
                put(&mut m, "presentation", s("pills"));
                m
            }
        }
    }
}

pub(super) static AREA: Area = Area {
    id: "media",
    title: "Media & Voice",
    commands: COMMANDS,
    views: VIEWS,
    internal: INTERNAL,
    project,
    screen,
};

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_fs::MetadataExt;

    fn fresh() -> Json {
        let mut st = super::super::coverage_tests::fresh_state();
        let _ = harness_rules::adopt_current(&mut st);
        st
    }

    fn invoke_at(st: &mut Json, root: &str, id: &str, params: &Json) -> Result<(Json, Vec<Json>)> {
        for attempt in 0..8 {
            let mut trial = st.clone();
            let mut effects = Vec::new();
            let res = invoke(&mut trial, Scope::Admin, id, params, &mut |state, action, inputs| {
                let out = super::super::super::event(&obj(vec![
                    ("state", state.clone()),
                    ("action", s(action)),
                    ("inputs", inputs),
                    ("root", s(root)),
                ]))?;
                *state = get(&out, "state").clone();
                effects.push(get(&out, "effect").clone());
                Ok(out)
            });
            match res {
                Ok(out) => {
                    *st = trial;
                    return Ok((out, effects));
                }
                Err(e) if attempt < 7 && e.contains("Current user rules changed during this operation") => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn seed_temp_workspace(st: &mut Json, tag: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("rllm-media-{tag}-{}", now()));
        fs::create_dir_all(dir.join("service-files")).unwrap();
        let canon = dir.canonicalize().unwrap();
        let meta = fs::metadata(&canon).unwrap();
        let root_str = canon.to_string_lossy().into_owned();
        put(st, "approval_root", s(&root_str));
        put(st, "approval_root_identity", s(&format!("{}:{}", meta.dev(), meta.ino())));
        (canon, root_str)
    }

    fn minimal_png() -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let ihdr = [0u8, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        fn chunk(kind: &[u8; 4], data: &[u8], out: &mut Vec<u8>) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut crc: u32 = 0xffff_ffff;
            for &b in kind.iter().chain(data.iter()) {
                crc ^= b as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
                }
            }
            out.extend_from_slice(&(!crc).to_be_bytes());
        }
        chunk(b"IHDR", &ihdr, &mut p);
        chunk(b"IDAT", &[0x78, 0x01, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01], &mut p);
        chunk(b"IEND", &[], &mut p);
        p
    }

    fn seed_voice_services(st: &mut Json) {
        put(
            st,
            "profiles",
            Arr(vec![obj(vec![
                ("name", s("Local")),
                ("endpoint", s("http://127.0.0.1:8080/v1/chat/completions")),
                ("model", s("m")),
                ("protocol", s("chat")),
                ("key", s("SECRET-VOICE-KEY")),
            ])]),
        );
        put(st, "selected", Num("0".into()));
        connection_migration::apply(st);
        put(
            st,
            "service_connections",
            obj(vec![
                ("version", Num("1".into())),
                (
                    "hosts",
                    Arr(vec![obj(vec![
                        ("id", s("speech_host")),
                        ("url", s("https://api.example.com")),
                        ("enabled", Bool(true)),
                    ])]),
                ),
                (
                    "routes",
                    Arr(vec![
                        obj(vec![
                            ("id", s("stt")),
                            ("host", s("speech_host")),
                            ("capability", s("speech_recognition")),
                            ("method", s("POST")),
                            ("path", s("/stt")),
                            ("request_format", s("multipart")),
                            ("response", s("text")),
                            ("enabled", Bool(true)),
                        ]),
                        obj(vec![
                            ("id", s("tts")),
                            ("host", s("speech_host")),
                            ("capability", s("speech_synthesis")),
                            ("method", s("POST")),
                            ("path", s("/tts")),
                            ("request_format", s("json")),
                            ("response", s("binary")),
                            ("enabled", Bool(true)),
                        ]),
                    ]),
                ),
                (
                    "defaults",
                    obj(vec![
                        ("speech_recognition", obj(vec![("routes", Arr(vec![s("stt")]))])),
                        ("speech_synthesis", obj(vec![("routes", Arr(vec![s("tts")]))])),
                    ]),
                ),
            ]),
        );
    }

    #[test]
    fn voice_settings_permissions_enable_listen_record_transcribe_speak_stop() {
        let mut st = fresh();
        let (ws, root_str) = seed_temp_workspace(&mut st, "voice");
        seed_voice_services(&mut st);

        // Save voice settings
        invoke_at(
            &mut st,
            &root_str,
            "media.voice_settings_save",
            &obj(vec![
                ("silence_ms", Num("1200".into())),
                ("threshold", Num("750".into())),
                ("max_seconds", Num("25".into())),
                ("background", Bool(true)),
                ("interruption", Bool(true)),
                ("voice_prompt", s("Calm assistant")),
                ("role_prompt", s("Be brief")),
            ]),
        )
        .unwrap();
        let proj = project(&st);
        let vs = get(&proj, "voice_settings");
        assert_eq!(number(vs, "silence_ms"), 1200);
        assert_eq!(number(vs, "threshold"), 750);
        assert!(boolean(vs, "background"));
        assert!(boolean(vs, "interruption"));

        // Permissions effect
        let (_, perm_eff) = invoke_at(&mut st, &root_str, "media.voice_permissions", &obj(vec![])).unwrap();
        assert_eq!(text(perm_eff.last().unwrap(), "kind"), "microphone_permissions");

        // Enable manual voice conversation
        invoke_at(
            &mut st,
            &root_str,
            "media.voice_enable",
            &obj(vec![
                ("open_microphone", Bool(false)),
                ("background", Bool(false)),
            ]),
        )
        .unwrap();
        assert!(voice::authorized(&st), "notice={}", text(&st, "notice"));

        // Enable open-microphone voice conversation -> emits voice_listen effect
        let (_, open_eff) = invoke_at(
            &mut st,
            &root_str,
            "media.voice_enable",
            &obj(vec![("open_microphone", Bool(true))]),
        )
        .unwrap();
        assert_eq!(text(open_eff.last().unwrap(), "kind"), "voice_listen");

        // Resume listening explicitly
        let (_, listen_eff) = invoke_at(&mut st, &root_str, "media.voice_listen", &obj(vec![])).unwrap();
        assert_eq!(text(&listen_eff[0], "kind"), "voice_listen");

        // Record audio & stop recording
        let (_, rec_eff) = invoke_at(&mut st, &root_str, "media.voice_record", &obj(vec![])).unwrap();
        assert_eq!(text(&rec_eff[0], "kind"), "media_record");
        let (_, stop_rec_eff) = invoke_at(&mut st, &root_str, "media.record_stop", &obj(vec![])).unwrap();
        assert_eq!(text(&stop_rec_eff[0], "kind"), "media_record_stop");
        media::interrupt(&mut st);

        // Transcribe & speak stage approval or service call
        let wav = {
            let mut w = vec![0u8; 44];
            w[0..4].copy_from_slice(b"RIFF");
            w[4..8].copy_from_slice(&(36u32.to_le_bytes()));
            w[8..12].copy_from_slice(b"WAVE");
            w
        };
        let audio_rec = media::store(&st, &wav, "clip.wav", "audio", "input").unwrap();
        put(&mut st, "media_input", audio_rec);
        invoke_at(&mut st, &root_str, "media.voice_transcribe", &obj(vec![])).unwrap();
        assert_eq!(text(get(&st, "pending"), "voice_phase"), "transcript", "notice={}", text(&st, "notice"));
        put(&mut st, "pending", Null);

        let mut c = chat(&st);
        put(&mut c, "messages", Arr(vec![obj(vec![("role", s("assistant")), ("content", s("Hello world"))])]));
        replace_chat(&mut st, c);
        invoke_at(&mut st, &root_str, "media.voice_speak", &obj(vec![])).unwrap();
        assert!(matches!(
            text(get(&st, "pending"), "voice_phase").as_str(),
            "synthesis" | "manual_synthesis"
        ));

        // Stop playback & stop voice
        let (_, pb_eff) = invoke_at(&mut st, &root_str, "media.playback_stop", &obj(vec![])).unwrap();
        assert_eq!(text(&pb_eff[0], "kind"), "media_playback_stop");
        let (_, vs_eff) = invoke_at(&mut st, &root_str, "media.voice_stop", &obj(vec![])).unwrap();
        assert!(matches!(text(&vs_eff[0], "kind").as_str(), "media_playback_stop" | "cancel"));
        assert!(!voice::authorized(&st));

        // Project must never leak profile secret
        assert!(!project(&st).string().contains("SECRET-VOICE-KEY"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn local_media_files_artifacts_pick_attach_preview_export_remove() {
        let mut st = fresh();
        let (ws, root_str) = seed_temp_workspace(&mut st, "files");
        put(&mut st, "drive", obj(vec![("url", s("https://dav.example.com/rllm/"))]));

        let img_rec = media::store(&st, &minimal_png(), "shot.png", "image", "input").unwrap();
        let file_name = text(&img_rec, "path").strip_prefix("service-files/").unwrap().to_string();
        put(&mut st, "media_input", img_rec.clone());
        media::retain_artifact(&mut st, &img_rec).unwrap();

        // Pick input emits media_pick
        let (_, pick_eff) = invoke_at(&mut st, &root_str, "media.pick_input", &obj(vec![])).unwrap();
        assert_eq!(text(&pick_eff[0], "kind"), "media_pick");
        media::interrupt(&mut st);

        // Attach input image to draft
        invoke_at(&mut st, &root_str, "media.attach_input", &obj(vec![])).unwrap();
        assert_eq!(array(&chat(&st), "draft_attachments").len(), 1, "notice={}", text(&st, "notice"));

        // Clear input
        invoke_at(&mut st, &root_str, "media.clear_input", &obj(vec![])).unwrap();
        assert_eq!(get(&st, "media_input"), &Null);

        // Select artifact, attach output, preview, export
        invoke_at(
            &mut st,
            &root_str,
            "media.select_artifact",
            &obj(vec![("artifact_index", s("0"))]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "service_artifact"), "kind"), "image");

        invoke_at(&mut st, &root_str, "media.attach_output", &obj(vec![])).unwrap();
        assert_eq!(array(&chat(&st), "draft_attachments").len(), 2);

        let (_, prev_eff) = invoke_at(&mut st, &root_str, "media.preview_artifact", &obj(vec![])).unwrap();
        assert_eq!(text(&prev_eff[0], "kind"), "media_preview");

        let (_, exp_eff) = invoke_at(&mut st, &root_str, "media.export_artifact", &obj(vec![])).unwrap();
        assert!(!text(&exp_eff[0], "kind").is_empty(), "notice={}", text(&st, "notice"));
        put(&mut st, "busy", Bool(false));
        put(&mut st, "project_prepare", Null);
        put(&mut st, "project_transfer", Null);

        let (_, fexp_eff) = invoke_at(
            &mut st,
            &root_str,
            "media.file_export",
            &obj(vec![("id", s(&file_name))]),
        )
        .unwrap();
        assert!(!text(fexp_eff.last().unwrap(), "kind").is_empty(), "notice={}", text(&st, "notice"));
        put(&mut st, "busy", Bool(false));
        put(&mut st, "project_prepare", Null);
        put(&mut st, "project_transfer", Null);

        // Scope check: Operate cannot remove local file (requires Admin)
        let denied = invoke(
            &mut st,
            Scope::Operate,
            "media.file_remove",
            &obj(vec![("id", s(&file_name))]),
            &mut |_, _, _| unreachable!("scope check must reject"),
        );
        assert!(denied.is_err());

        // Remove file permanently
        invoke_at(
            &mut st,
            &root_str,
            "media.file_remove",
            &obj(vec![("id", s(&file_name))]),
        )
        .unwrap();
        assert!(!ws.join("service-files").join(&file_name).exists());

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn wallpaper_and_captures() {
        let mut st = fresh();

        let (_, pick_eff) = invoke_at(&mut st, "", "media.wallpaper_pick", &obj(vec![])).unwrap();
        assert_eq!(text(&pick_eff[0], "kind"), "wallpaper_picker");

        invoke_at(
            &mut st,
            "",
            "media.wallpaper_set",
            &obj(vec![("file", s("/tmp/staged_bg.png"))]),
        )
        .unwrap();
        assert_eq!(text(&project(&st), "wallpaper"), "file:///tmp/staged_bg.png");
        assert_eq!(text(&project(&st), "background_mode"), "image");

        invoke_at(
            &mut st,
            "",
            "media.capture_file",
            &obj(vec![
                ("path", s("index.html")),
                ("output", s("page.png")),
                ("width", Num("800".into())),
                ("height", Num("600".into())),
            ]),
        )
        .unwrap();
        assert_eq!(text(get(&st, "pending"), "tool"), "capture");
        put(&mut st, "pending", Null);

        let (_, url_eff) = invoke_at(
            &mut st,
            "",
            "media.capture_url",
            &obj(vec![
                ("url", s("https://example.com")),
                ("output", s("remote.png")),
                ("capture_resources", Bool(true)),
            ]),
        )
        .unwrap();
        let last_eff = url_eff.last().unwrap();
        assert!(
            text(get(&st, "pending"), "tool") == "web_read"
                || (text(last_eff, "kind") == "network" && text(last_eff, "purpose") == "web_tool"),
            "expected staged web_read or dispatched web_tool effect; notice={}",
            text(&st, "notice")
        );
    }

    #[test]
    fn apps_observation_commands() {
        let mut st = fresh();

        // Disable then enable
        invoke_at(&mut st, "", "media.apps_toggle", &obj(vec![("enabled", Bool(false))])).unwrap();
        assert!(!boolean(&project(&st), "apps_enabled"));
        invoke_at(&mut st, "", "media.apps_toggle", &obj(vec![("enabled", Bool(true))])).unwrap();
        assert!(boolean(&project(&st), "apps_enabled"));

        // Catalog request
        let (_, cat_eff) = invoke_at(&mut st, "", "media.apps_catalog", &obj(vec![])).unwrap();
        assert_eq!(text(&cat_eff[0], "kind"), "app_observation");
        assert_eq!(text(&cat_eff[0], "operation"), "catalog");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "apps_expected", Null);

        // Seed catalog entry
        put(
            &mut st,
            "apps_catalog",
            Arr(vec![obj(vec![
                ("package", s("com.example.demo")),
                ("label", s("Demo")),
                ("system", Bool(false)),
            ])]),
        );

        // Select app
        invoke_at(&mut st, "", "media.app_select", &obj(vec![("id", s("com.example.demo"))])).unwrap();
        assert_eq!(text(&st, "apps_selected"), "com.example.demo");

        // Exclude then include
        invoke_at(
            &mut st,
            "",
            "media.app_exclusion",
            &obj(vec![("id", s("com.example.demo")), ("exclude", Bool(true))]),
        )
        .unwrap();
        assert!(array(&st, "apps_excluded").contains(&s("com.example.demo")));
        invoke_at(
            &mut st,
            "",
            "media.app_exclusion",
            &obj(vec![("id", s("com.example.demo")), ("exclude", Bool(false))]),
        )
        .unwrap();
        assert!(!array(&st, "apps_excluded").contains(&s("com.example.demo")));

        // Details request
        let (_, det_eff) = invoke_at(&mut st, "", "media.app_details", &obj(vec![("id", s("com.example.demo"))])).unwrap();
        assert_eq!(text(det_eff.last().unwrap(), "operation"), "details");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "apps_expected", Null);

        // Usage toggle, settings, day/week reads
        invoke_at(&mut st, "", "media.apps_usage_toggle", &obj(vec![("enabled", Bool(true))])).unwrap();
        assert!(boolean(&project(&st), "apps_usage_enabled"));

        let (_, set_eff) = invoke_at(&mut st, "", "media.apps_usage_settings", &obj(vec![])).unwrap();
        assert_eq!(text(&set_eff[0], "kind"), "app_usage_settings");

        let (_, day_eff) = invoke_at(
            &mut st,
            "",
            "media.app_usage",
            &obj(vec![("id", s("com.example.demo")), ("window", s("day"))]),
        )
        .unwrap();
        assert_eq!(text(day_eff.last().unwrap(), "operation"), "usage");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "apps_expected", Null);

        let (_, week_eff) = invoke_at(
            &mut st,
            "",
            "media.app_usage",
            &obj(vec![("id", s("com.example.demo")), ("window", s("week"))]),
        )
        .unwrap();
        assert_eq!(text(week_eff.last().unwrap(), "operation"), "usage");
        put(&mut st, "busy", Bool(false));
        put(&mut st, "apps_expected", Null);

        invoke_at(&mut st, "", "media.apps_usage_toggle", &obj(vec![("enabled", Bool(false))])).unwrap();
        assert!(!boolean(&project(&st), "apps_usage_enabled"));
    }
}
