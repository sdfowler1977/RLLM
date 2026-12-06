//! AICore function-call / function-response turn-shape helpers.
//! These are protocol rules, not the Android Prompt API client, so they
//! compile on every host that may annotate or project an aicore conversation.
use super::*;
/// True when a provider call id and function name are usable on the AICore wire.
pub(super) fn identity_valid(id: &str, name: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
        && !name.is_empty() && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The structured row of one conversation turn, or None when the turn is pure
/// text. Call rows ride on assistant turns; result rows ride on user turns.
pub(super) fn row(message: &Json) -> Result<Option<Json>> {
    let call = message.get("call").ok();
    let result = message.get("result").ok();
    match (call, result) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err("AICore structured turns carry either a function call or a function result".into()),
        (Some(call), None) => {
            if field(message, "role")? != "assistant" {
                return Err("AICore function calls ride on assistant turns".into());
            }
            let id = field(call, "id")?;
            let name = field(call, "name")?;
            if !identity_valid(id, name) {
                return Err("AICore function rows require a provider call identity and a function name".into());
            }
            let Obj(arguments) = call.get("arguments")? else {
                return Err("AICore function-call arguments must be an object".into());
            };
            Ok(Some(obj(vec![
                ("kind", s("call")), ("id", s(id)), ("name", s(name)), ("arguments", Obj(arguments.clone())),
            ])))
        }
        (None, Some(result)) => {
            if field(message, "role")? != "user" {
                return Err("AICore function results ride on user turns".into());
            }
            let id = field(result, "id")?;
            let name = field(result, "name")?;
            if !identity_valid(id, name) {
                return Err("AICore function rows require a provider call identity and a function name".into());
            }
            let Obj(response) = result.get("response")? else {
                return Err("AICore function results must carry an object response".into());
            };
            Ok(Some(obj(vec![
                ("kind", s("result")), ("id", s(id)), ("name", s(name)), ("response", Obj(response.clone())),
            ])))
        }
    }
}

/// The message-level call row derived from a bound provider wire call in chat
/// tool_calls shape. An unusable wire identity falls back to the ordinary text
/// replay instead of failing the turn.
pub(super) fn wire_call(wire: &Json) -> Option<Json> {
    let id = wire.get("id").and_then(|value| value.text()).ok()?;
    let function = wire.get("function").ok()?;
    let name = function.get("name").and_then(|value| value.text()).ok()?;
    if !identity_valid(id, name) {
        return None;
    }
    let arguments = parse(function.get("arguments").and_then(|value| value.text()).ok()?).ok()?;
    let Obj(fields) = arguments else {
        return None;
    };
    Some(obj(vec![("id", s(id)), ("name", s(name)), ("arguments", Obj(fields.clone()))]))
}

/// Index of the last turn whose function call has no matching typed result
/// anywhere later in the conversation. None when every call is answered or no
/// structured call exists.
pub(super) fn unanswered(messages: &[Json]) -> Option<usize> {
    (0..messages.len()).rev().find_map(|index| {
        let call = messages[index].get("call").ok()?;
        let id = call.get("id").and_then(|value| value.text()).ok()?;
        let answered = messages[index + 1..].iter().any(|later| {
            later.get("result").is_ok_and(|result| {
                result.get("id").is_ok_and(|value| value.text() == Ok(id))
            })
        });
        (!answered).then_some(index)
    })
}

/// The provider identity of the call carried by one turn, when it has a usable
/// one.
pub(super) fn call_identity(message: &Json) -> Option<(String, String)> {
    let call = message.get("call").ok()?;
    let id = call.get("id").and_then(|value| value.text()).ok()?.to_owned();
    let name = call.get("name").and_then(|value| value.text()).ok()?.to_owned();
    if !identity_valid(&id, &name) {
        return None;
    }
    Some((id, name))
}
