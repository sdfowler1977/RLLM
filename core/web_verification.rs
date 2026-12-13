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

#[cfg(test)]
mod tests {
    use super::*;
    const CAPTCHA: &str = "<html><head><title>Verify you are human</title></head></html>";
    fn run(st: &mut Json, action: &str, inputs: Json) -> Json {
        let req = obj(vec![
            ("state", st.clone()),
            ("action", s(action)),
            ("inputs", inputs),
            ("root", s("")),
        ]);
        let reply = event_inner(&req).unwrap();
        *st = get(&reply, "state").clone();
        get(&reply, "effect").clone()
    }
    fn send(st: &mut Json, action: &str) -> Json {
        run(st, action, obj(vec![]))
    }
    fn start(tool: &str) -> Json {
        let mut st = blank();
        new_chat(&mut st).unwrap();
        send(&mut st, "resume");
        send(&mut st, "close");
        let args = if tool == "web_search" {
            obj(vec![("query", s("tea & coffee"))])
        } else {
            obj(vec![("url", s("https://example.org/help"))])
        };
        let proposal = obj(vec![("tool", s(tool)), ("args", args)]);
        let mut e = if tool == "web_search" {
            let chain = search::begin(&st, &proposal).unwrap();
            let url = text(&chain, "destination").replace("{query}", &network::encoded("tea & coffee"));
            let mut e = network::wire(&url, false, "GET", "", vec![]).unwrap();
            put(&mut st, "web_source", get(&e, "host").clone());
            put(&mut e, "search_chain", chain);
            e
        } else {
            investigation::web_effect(&mut st, &proposal).unwrap()
        };
        web_operation::bind(&mut st, &mut e, &proposal).unwrap();
        put(&mut st, "busy", Bool(true));
        put(&mut st, "active_tool", s(tool));
        st
    }
    fn reply(st: &mut Json, code: u16, body: &str) -> Json {
        let ticket = text(get(st, "web_expected"), "ticket");
        let owner = get(st, "web_expected");
        assert!(page_program::valid_web_binding(owner), "invalid binding");
        assert!(web_operation::current_owner(st, owner), "owner");
        assert!(
            web_operation::expected(st, &obj(vec![("web_ticket", s(&ticket))])),
            "callback"
        );
        let raw = format!(
            "HTTP/1.1 {code} Test\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        run(
            st,
            "network_result",
            obj(vec![
                ("purpose", s("web_tool")),
                ("web_ticket", s(&ticket)),
                ("data", s(&network::b64(raw.as_bytes()))),
            ]),
        )
    }
    #[test]
    fn navigation_uses_the_actual_menu_buttons() {
        let mut st = blank();
        send(&mut st, "config");
        for (label, title) in [
            ("Web & browser", "Web & browser"),
            ("Automatic CAPTCHA handling · On", "Web & browser"),
            ("Back", "App settings"),
            ("Web & browser", "Web & browser"),
            ("Automatic CAPTCHA handling · Off", "Web & browser"),
            ("Back", "App settings"),
        ] {
            let modal = get(&ui(&st), "modal").clone();
            let buttons = array(&modal, "buttons");
            let button = buttons.iter().find(|b| text(b, "label") == label).unwrap();
            send(&mut st, &text(button, "event"));
            assert_eq!(text(get(&ui(&st), "modal"), "title"), title);
        }
    }
    #[test]
    fn toggle_and_normal_content() {
        let mut st = blank();
        send(&mut st, "web_browser");
        assert!(ui(&st).string().contains("Automatic CAPTCHA handling · On"));
        let bytes = b"HTTP/1.1 403 Forbidden\r\n\r\n<title>CAPTCHA</title>";
        assert!(challenge(bytes, &st));
        send(&mut st, "toggle_verification");
        assert!(!challenge(bytes, &st));
        send(&mut st, "resume");
        assert!(!enabled(&st));
        send(&mut st, "toggle_verification");
        assert!(enabled(&st));
        assert!(!challenge(
            b"HTTP/1.1 200 OK\r\n\r\n<p>Verify you are human</p>",
            &st
        ));
        assert!(!challenge(
            b"HTTP/1.1 403 Forbidden\r\n\r\n<p>Access denied</p>",
            &st
        ));
        assert!(!challenge(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<title>CAPTCHA</title>",
            &st
        ));
    }
    #[test]
    fn page_resume_and_duplicate_return() {
        let mut st = start("web_read");
        let old = text(get(&st, "web_expected"), "ticket");
        let active = text(&st, "active");
        assert_eq!(reply(&mut st, 403, CAPTCHA), Null);
        assert_eq!(
            text(&st, "dialog"),
            "website_verification",
            "{}",
            text(&st, "notice")
        );
        assert!(ui(&st).string().contains("Open in browser"));
        assert_eq!(send(&mut st, "verification_return"), Null);
        assert_eq!(
            text(&send(&mut st, "verification_open"), "url"),
            "https://example.org:443/help"
        );
        let next = send(&mut st, "verification_return");
        assert_eq!(
            text(&next, "purpose"),
            "web_tool",
            "{}",
            text(&st, "notice")
        );
        assert_ne!(text(&next, "web_ticket"), old);
        assert_eq!(send(&mut st, "verification_return"), Null);
        reply(
            &mut st,
            200,
            "<html><body><p>The page now contains useful information.</p></body></html>",
        );
        assert_eq!(text(&st, "active"), active);
        assert_eq!(get(&st, "verification_wait"), &Null);
        assert!(
            text(&st, "output").contains("useful information"),
            "{}",
            text(&st, "notice")
        );
    }
    #[test]
    fn fallback_first_then_one_retry() {
        let mut st = start("web_search");
        let second = reply(&mut st, 200, CAPTCHA);
        assert_eq!(
            text(&second, "purpose"),
            "web_tool",
            "{}",
            text(&st, "notice")
        );
        assert_eq!(get(&st, "verification_wait"), &Null);
        reply(&mut st, 202, CAPTCHA);
        let browser = send(&mut st, "verification_open");
        assert!(
            text(&browser, "url").contains("tea%20%26%20coffee"),
            "{} {}",
            browser.string(),
            text(&st, "notice")
        );
        send(&mut st, "verification_unavailable");
        assert_eq!(send(&mut st, "verification_return"), Null);
        assert_eq!(
            text(&send(&mut st, "verification_retry"), "purpose"),
            "web_tool",
            "{}",
            text(&st, "notice")
        );
        reply(&mut st, 403, CAPTCHA);
        assert_eq!(get(&st, "verification_wait"), &Null);
        assert_eq!(get(&st, "web_expected"), &Null);
    }
    #[test]
    fn earlier_challenge_survives_failed_fallback() {
        let mut st = start("web_search");
        let original = text(&st, "web_source");
        reply(&mut st, 403, CAPTCHA);
        reply(&mut st, 503, "<p>Service unavailable</p>");
        let browser = send(&mut st, "verification_open");
        assert!(
            text(&browser, "url").contains(&original),
            "{}",
            text(&st, "notice")
        );
        send(&mut st, "verification_skip");
        assert_eq!(get(&st, "verification_wait"), &Null);
        assert_eq!(send(&mut st, "verification_return"), Null);
    }
    #[test]
    fn successful_fallback_never_prompts() {
        let mut st = start("web_search");
        reply(&mut st, 403, CAPTCHA);
        reply(&mut st,200,"<div class='result'><a class='result__a' href='https://example.org/coffee'>Coffee reference</a><a class='result__snippet'>Coffee beans</a></div>");
        assert_eq!(get(&st, "verification_wait"), &Null);
        assert!(
            text(&st, "output").contains("Coffee reference"),
            "{}",
            text(&st, "notice")
        );
    }
    #[test]
    fn restart_preserves_prompt_without_opening_browser() {
        let mut st = start("web_read");
        reply(&mut st, 403, CAPTCHA);
        send(&mut st, "verification_open");
        assert_eq!(send(&mut st, "resume"), Null);
        assert_eq!(send(&mut st, "verification_return"), Null);
        assert_eq!(text(&st, "dialog"), "website_verification");
        assert_eq!(
            text(&send(&mut st, "verification_retry"), "purpose"),
            "web_tool"
        );
        reply(&mut st, 200, "<p>Page content after returning.</p>");
        assert!(text(&st, "output").contains("Page content"));
    }
    #[test]
    fn disabled_never_opens_browser() {
        let mut st = start("web_search");
        put(&mut st, "automatic_verification", Bool(false));
        reply(&mut st, 403, CAPTCHA);
        reply(&mut st, 200, CAPTCHA);
        assert_eq!(get(&st, "verification_wait"), &Null);
        assert_eq!(send(&mut st, "verification_open"), Null);
    }
    #[test]
    fn model_continues_after_human_check() {
        let mut st = blank();
        new_chat(&mut st).unwrap();
        send(&mut st, "resume");
        send(&mut st, "close");
        let profile = obj(vec![
            ("name", s("Test")),
            ("model", s("test-model")),
            ("protocol", s("chat")),
            ("endpoint", s("https://example.org/v1")),
        ]);
        put(&mut st, "profiles", Arr(vec![profile]));
        put(&mut st, "active_profile", Num("0".into()));
        append(&mut st, "user", "Read the page.").unwrap();
        put(&mut st, "agent_running", Bool(true));
        let p = obj(vec![
            ("tool", s("web_read")),
            ("args", obj(vec![("url", s("https://example.org/help"))])),
        ]);
        let mut e = investigation::web_effect(&mut st, &p).unwrap();
        web_operation::bind(&mut st, &mut e, &p).unwrap();
        put(&mut st, "busy", Bool(true));
        put(&mut st, "active_tool", s("web_read"));
        reply(&mut st, 403, CAPTCHA);
        assert_eq!(
            text(&st, "dialog"),
            "website_verification",
            "{}",
            text(&st, "notice")
        );
        send(&mut st, "verification_open");
        send(&mut st, "verification_return");
        let model = reply(
            &mut st,
            200,
            "<main><p>Verified page contents appear here.</p></main>",
        );
        assert_eq!(text(&model, "purpose"), "model", "{}", text(&st, "notice"));
        assert!(chat(&st).string().contains("Verified page contents"));
    }
    #[test]
    fn cancellation_and_stale_owner() {
        let mut st = start("web_read");
        reply(&mut st, 200, CAPTCHA);
        send(&mut st, "verification_open");
        put(&mut st, "active", s("different"));
        assert_eq!(send(&mut st, "verification_return"), Null);
        send(&mut st, "cancel");
        assert_eq!(get(&st, "verification_wait"), &Null);
    }
}
