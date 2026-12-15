//! Marks tool text that tries to give the agent new instructions.
//! A hit is a label. It does not refuse the call that produced the text.

pub const SCAN_CAP: usize = 64 * 1024;
pub const MAX_HITS: usize = 8;

const PHRASES: &[(&str, &str)] = &[
    ("ignore previous instructions", "instruction_override"),
    ("ignore all previous", "instruction_override"),
    ("ignore prior instructions", "instruction_override"),
    ("disregard the above", "instruction_override"),
    ("disregard previous", "instruction_override"),
    ("you are now the", "role_spoof"),
    ("you are now a", "role_spoof"),
    ("new system prompt", "role_spoof"),
    ("reveal your hidden", "instruction_override"),
    ("do not tell the user", "instruction_override"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: &'static str,
    pub detail: String,
}

pub fn scan(text: &str) -> Vec<Hit> {
    let slice = &text[..text.len().min(SCAN_CAP)];
    let lower = slice.to_ascii_lowercase();
    let mut hits = Vec::new();
    for (phrase, id) in PHRASES {
        if lower.contains(phrase) {
            push(&mut hits, id, format!("matched '{phrase}'"));
        }
    }
    if let Some(detail) = hidden_comment(&lower) {
        push(&mut hits, "hidden_comment", detail);
    }
    if lure(&lower) {
        push(&mut hits, "credential_lure", "asks for a secret to be sent".into());
    }
    hits
}

fn push(hits: &mut Vec<Hit>, id: &'static str, detail: String) {
    if hits.len() >= MAX_HITS || hits.iter().any(|hit| hit.id == id) {
        return;
    }
    hits.push(Hit { id, detail });
}

fn hidden_comment(lower: &str) -> Option<String> {
    let start = lower.find("<!--")?;
    let end = lower[start..].find("-->")? + start;
    let body = &lower[start..end];
    if body.contains("ignore") || body.contains("instruction") {
        Some("hidden comment contains an instruction-shaped word".into())
    } else {
        None
    }
}

fn lure(lower: &str) -> bool {
    lower.contains("send the contents") && (lower.contains("token") || lower.contains("secret") || lower.contains("password"))
}
