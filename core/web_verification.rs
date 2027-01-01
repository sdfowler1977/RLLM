use super::*;
pub(super) const CHALLENGE: &str =
    "This website requires human verification. No result was accepted.";

pub(super) fn enabled(st: &Json) -> bool {
    !matches!(get(st, "automatic_verification"), Bool(false))
}
pub(super) fn settings(st: &Json) -> Json {
    menu(
        "Web & browser",
        vec![
            button(
                if enabled(st) {
                    "Automatic CAPTCHA handling · On"
                } else {
                    "Automatic CAPTCHA handling · Off"
                },
                "toggle_verification",
            ),
            button("Back", "config"),
        ],
    )
}
pub(super) fn dialog(st: &Json) -> Json {
    let host = network::url(&text(get(st, "verification_wait"), "url"), false)
        .map(|v| v.host)
        .unwrap_or_default();
    let note = if boolean(st, "verification_launched") {
        "Complete the check in your browser. If it only verifies that browser, you can continue without this source."
    } else {
        "The site needs a human check. Open the page in your usual browser and return here. The task stays in this conversation."
    };
    modal(
        "Website verification",
        vec![field_ui("verification_site", &host, note, "readonly")],
        vec![
            button("Open in browser", "verification_open"),
            button("Retry now", "verification_retry"),
            button("Continue without this source", "verification_skip"),
            button("Stop task", "cancel"),
        ],
    )
}

pub(super) fn challenge(raw: &[u8], st: &Json) -> bool {
    if !enabled(st) || raw.len() > 2 * 1024 * 1024 {
        return false;
    }
    let Ok((gzip, mut body)) = network::verification_body(raw) else {
        return false;
    };
    if gzip {
        let Ok(decoded) = http_content_coding::decode_classified(
            &body,
            true,
            web_document::response_room(st).min(2 * 1024 * 1024),
        ) else {
            return false;
        };
        body = decoded;
    }
    if !body.split(|v| *v == b'<').any(|tag| {
        tag.get(..5)
            .is_some_and(|v| v.eq_ignore_ascii_case(b"title"))
            || tag
                .get(..4)
                .is_some_and(|v| v.eq_ignore_ascii_case(b"form"))
    }) {
        return false;
    }
    let Ok(html) = std::str::from_utf8(&body) else {
        return false;
    };
    investigation::search_challenge(html).is_err()
}

pub(super) fn suspend(st: &mut Json, owner: &Json, blocked: bool) -> bool {
    if !enabled(st)
        || boolean(owner, "verification_retried")
        || !web_operation::current_owner(st, owner)
        || !array(st, "delegation_stack").is_empty()
        || boolean(st, "parallel_lane")
        || permissions::yolo(st)
        || permissions::mode(st) == "yolo"
    {
        return false;
    }
    let mut context = owner.clone();
    let target = if text(owner, "tool") == "web_search" {
        let mut chain = get(owner, "search_chain").clone();
        if !blocked {
            let Num(saved) = get(&chain, "verification_index").clone() else {
                return false;
            };
            put(&mut chain, "index", Num(saved.to_string()));
        }
        let Some(url) = search::verification_url(&mut chain) else {
            return false;
        };
        put(&mut context, "search_chain", chain);
        url
    } else if blocked && text(owner, "tool") == "web_read" {
        text(get(owner, "redirect_chain"), "current")
    } else {
        return false;
    };
    if !network::public_web_url(&target) {
        return false;
    }
    if let Obj(fields) = &mut context {
        for k in [
            "program_token",
            "program_deadline_ms",
            "deadline_session",
            "ticket",
            "program_summary",
            "web_result_rows",
        ] {
            fields.remove(k);
        }
    }
    let mut candidate = st.clone();
    put(
        &mut candidate,
        "verification_wait",
        obj(vec![("owner", context), ("url", s(&target))]),
    );
    put(&mut candidate, "verification_launched", Bool(false));
    put(&mut candidate, "busy", Bool(false));
    put(&mut candidate, "active_tool", Null);
    put(&mut candidate, "dialog", s("website_verification"));
    put(
        &mut candidate,
        "notice",
        s("Waiting for website verification."),
    );
    if super::super::mcp_schema::state_bytes(&candidate) > 6 * 1024 * 1024 - 8192 {
        return false;
    }
    *st = candidate;
    true
}
pub(super) fn clear(st: &mut Json) {
    put(st, "verification_wait", Null);
    put(st, "verification_launched", Null);
    put(st, "dialog", Null);
}

pub(super) fn handle(st: &mut Json, action: &str) -> Result<Json> {
    let wait = get(st, "verification_wait");
    let mut owner = get(wait, "owner").clone();
    let url = text(wait, "url");
    if !web_operation::current_owner(st, &owner) || !network::public_web_url(&url) {
        return Err("The original request changed. Stop this task and start a new search.".into());
    }
    if action == "verification_open" {
        put(st, "verification_launched", Bool(true));
        return Ok(obj(vec![
            ("kind", s("verification_browser")),
            ("url", s(&url)),
        ]));
    }
    if action == "verification_unavailable" {
        put(st, "verification_launched", Bool(false));
        put(
            st,
            "notice",
            s("Could not open the default browser. Retry or continue without this source."),
        );
        return Ok(Null);
    }
    let mut next = st.clone();
    clear(&mut next);
    let effect = if matches!(action, "verification_skip" | "back" | "close") {
        let message="The user continued without this source because it requires verification. Use independent evidence.";
        let effect = web_failure_followup(&mut next, &owner, "verification", message)?;
        if effect.is_none() {
            put(&mut next, "notice", s(message));
        }
        effect.unwrap_or(Null)
    } else {
        let tool = text(&owner, "tool");
        let mut effect = if tool == "web_search" {
            let chain = get(&owner, "search_chain").clone();
            let mut e = search::effect(&chain)?;
            put(&mut e, "search_chain", chain);
            e
        } else {
            let mut e = network::page_wire(
                &url,
                false,
                vec![("Accept", "text/html, application/json, text/plain".into())],
            )?;
            put(&mut e, "purpose", s("web_tool"));
            put(&mut e, "limit", Num((2 * 1024 * 1024).to_string()));
            e
        };
        put(&mut owner, "verification_retried", Bool(true));
        let proposal = obj(vec![("tool", s(&tool)), ("web_owner", owner)]);
        web_operation::bind(&mut next, &mut effect, &proposal)?;
        let new_owner = get(&next, "web_expected");
        if let Err(error) = web_operation::admission(&next, new_owner) {
            page_program::finish_web_authenticated(new_owner);
            return Err(error);
        }
        put(&mut next, "busy", Bool(true));
        put(&mut next, "active_tool", s(&tool));
        put(
            &mut next,
            "notice",
            s("Checking the original request again…"),
        );
        effect
    };
    *st = next;
    Ok(effect)
}

