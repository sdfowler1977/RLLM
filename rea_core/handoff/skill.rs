//! The Agent Skill rendering and the digest manifest.
//!
//! The same spec document the store holds is rendered here as a valid Agent
//! Skill: a SKILL.md whose frontmatter carries a conforming `name` and
//! `description`, in a directory whose final segment equals the name, with
//! the build procedure, the naming rules that travel with the spec, the
//! acceptance ladder, and the verification route in the body. The skill is
//! documentation: REA reads a recorded skill, it never runs it.
//!
//! The manifest carries every rendered file's SHA-256 digest and byte size,
//! computed by REA itself, so a host verifies each file before use and a
//! changed file revokes the manifest (the Skills extension's integrity rule,
//! implemented without a signature — no digital trail).
use crate::Json;
use crate::Json::Arr;

/// The reserved vendor words a skill or tool name may not contain (the
/// Agent Skills requirement; the list travels with the spec, ruling 4).
pub const RESERVED_WORDS: &[&str] = &["anthropic", "claude"];

/// The skill name bound: at most 64 characters.
pub const MAX_NAME_LENGTH: usize = 64;
/// The frontmatter description bound: at most 1024 characters.
pub const MAX_DESCRIPTION_LENGTH: usize = 1024;

/// Everything the renderer needs from the assembled spec.
pub struct SkillInput<'a> {
    pub skill_name: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub goal: &'a str,
    pub device_class: &'a str,
    pub protocol_facts: &'a [Json],
    pub route: &'a str,
    pub existing_operation: &'a str,
    pub files: &'a [Json],
    pub types: &'a [Json],
    pub tool_entry: &'a Json,
    pub acceptance: &'a [Json],
    pub spec_id: &'a str,
}

/// One rendered file's manifest row: path, byte size, digest.
pub fn manifest_row(path: &str, bytes: &[u8]) -> Json {
    crate::obj(vec![
        ("path", crate::s(path)),
        ("bytes", crate::Json::Num(bytes.len().to_string())),
        ("sha256", crate::s(&crate::cdp_client::sha256_hex(bytes))),
    ])
}

/// The manifest document for one skill: its name, the spec it belongs to,
/// and one row per rendered file.
pub fn manifest(skill_name: &str, spec_id: &str, files: &str, issued_at_utc: &str) -> Json {
    let bytes = files.as_bytes();
    crate::obj(vec![
        ("skill", crate::s(skill_name)),
        ("spec_id", crate::s(spec_id)),
        ("files", Arr(vec![manifest_row("SKILL.md", bytes)])),
        ("issued_at_utc", crate::s(issued_at_utc)),
    ])
}

/// Render the SKILL.md bytes for one spec.
pub fn render(input: &SkillInput) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("name: {}\n", input.skill_name));
    out.push_str(&format!("description: {}\n", input.description));
    out.push_str("---\n\n");
    out.push_str(&format!("# {}\n\n", input.title));
    out.push_str(&format!(
        "Use when the agent must carry out the task \"{}\" on the {} device class. \
         The skill carries the build spec: the files and types to build, the tool's \
         catalog entry, the acceptance ladder, and the verification route.\n\n",
        input.goal, input.device_class
    ));
    out.push_str("## Protocol facts\n\n");
    if input.protocol_facts.is_empty() {
        out.push_str(
            "No protocol facts were supplied with this spec. Work them out, record \
             them here with their provenance, and build against them.\n",
        );
    } else {
        for fact in input.protocol_facts {
            let name = crate::text(fact, "fact");
            let value = crate::text(fact, "value");
            let provenance = crate::text(fact, "provenance");
            let provenance = if provenance.is_empty() { "" } else { &format!(" ({provenance})") };
            out.push_str(&format!("- {name}: {value}{provenance}\n"));
        }
    }
    out.push_str("\n## Build in Rust\n\n");
    if input.route == "declare_existing_operation" && !input.existing_operation.is_empty() {
        out.push_str(&format!(
            "Route: declare_existing_operation. The capability is covered by the \
             existing operation `{}`, so the declaration path answers it and no Rust \
             build is owed.\n",
            input.existing_operation
        ));
    } else {
        out.push_str(
            "Route: build_in_rust. Build the tool in Rust from the file and type \
             lists below. No third-party program joins the tool's runtime path.\n",
        );
    }
    out.push_str("\n### Files\n\n");
    for file in input.files {
        let path = crate::text(file, "path");
        let purpose = crate::text(file, "purpose");
        if purpose.is_empty() {
            out.push_str(&format!("- `{path}`\n"));
        } else {
            out.push_str(&format!("- `{path}` — {purpose}\n"));
        }
    }
    out.push_str("\n### Types\n\n");
    if input.types.is_empty() {
        out.push_str(
            "No type list was supplied with this spec. Define the types the built \
             tool's input schema names, and record them here.\n",
        );
    } else {
        for item in input.types {
            if let Ok(name) = item.text() {
                out.push_str(&format!("- {name}\n"));
            }
        }
    }
    out.push_str("\n### Catalog entry\n\n");
    out.push_str("The built tool publishes exactly this entry:\n\n");
    out.push_str("```json\n");
    out.push_str(&input.tool_entry.string());
    out.push_str("\n```\n");
    out.push_str("\n## Naming rules\n\n");
    out.push_str(&format!(
        "- Tool names: at most {MAX_NAME_LENGTH} characters, lowercase letters, \
         digits and underscores. This tool's name is `{}`.\n",
        crate::text(input.tool_entry, "name")
    ));
    out.push_str(&format!(
        "- Skill names: at most {MAX_NAME_LENGTH} characters, lowercase letters, \
         digits and hyphens. This skill's name is `{}`, and the final segment of \
         its directory path equals the name.\n",
        input.skill_name
    ));
    out.push_str(
        "- No brand tokens, no hype words, and no version labels in any name.\n\
         - Reserved vendor words are not used: anthropic, claude.\n",
    );
    out.push_str("\n## Acceptance ladder\n\n");
    if input.acceptance.is_empty() {
        out.push_str("No acceptance criteria were supplied with this spec. Record \
                     them before building.\n");
    } else {
        for (index, row) in input.acceptance.iter().enumerate() {
            let id = crate::text(row, "id");
            let criterion = crate::text(row, "criterion");
            let label = if id.is_empty() { format!("{}", index + 1) } else { id };
            out.push_str(&format!("{index}. {label} — {criterion}\n"));
        }
    }
    out.push_str("\n## Verification route\n\n");
    out.push_str(&format!(
        "1. Build the tool in Rust per the file and type lists; run the acceptance \
         ladder in order.\n\
         2. Record this skill in the harness store at \
         `.qwen/skills/{skill}/SKILL.md` with the frontmatter above, byte-for-byte \
         when you can.\n\
         3. Have REA verify the record: call `verify_recorded_skill` with this \
         spec's id (`{spec}`). REA resolves the canonical in-repo harness store, \
         validates the frontmatter, and compares the recorded file against the \
         digest manifest it issued for this skill.\n\
         4. A verified record is product knowledge: the next plan for the class \
         names this skill instead of re-deriving it.\n",
        skill = input.skill_name,
        spec = input.spec_id,
    ));
    out.push_str("\n## Prohibited\n\n");
    out.push_str(
        "- No third-party program on the built tool's runtime path.\n\
         - No runtime dependency outside the product's own code.\n\
         - No Python runtime file.\n\
         - No brand tokens, hype words, or version labels in names.\n",
    );
    out
}

/// Validate a SKILL.md frontmatter block against the Agent Skills rules:
/// the file opens with `---`, the block closes with `---`, `name` is present,
/// at most 64 characters of lowercase letters, digits and hyphens, not a
/// reserved vendor word, and `description` is present and at most 1024
/// characters. Returns the findings; empty means the frontmatter conforms.
pub fn frontmatter_issues(skill_md: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let mut lines = skill_md.lines();
    if lines.next().map(str::trim) != Some("---") {
        issues.push("the file does not open with a --- frontmatter delimiter".to_owned());
        return issues;
    }
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut closed = false;
    for line in lines {
        if line.trim() == "---" {
            closed = true;
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            let value = value.trim().to_owned();
            if key == "name" {
                name = Some(value);
            } else if key == "description" {
                description = Some(value);
            }
        }
    }
    if !closed {
        issues.push("the frontmatter block is never closed".to_owned());
        return issues;
    }
    let Some(name) = name else {
        issues.push("the frontmatter has no name".to_owned());
        return issues;
    };
    let Some(description) = description else {
        issues.push("the frontmatter has no description".to_owned());
        return issues;
    };
    if name.is_empty() {
        issues.push("the frontmatter name is empty".to_owned());
    } else if name.len() > MAX_NAME_LENGTH {
        issues.push(format!("the frontmatter name exceeds {MAX_NAME_LENGTH} characters"));
    } else if !name.chars().all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-') {
        issues.push("the frontmatter name carries a character outside lowercase letters, digits and hyphens".to_owned());
    } else if RESERVED_WORDS.iter().any(|word| name.contains(word)) {
        issues.push("the frontmatter name contains a reserved vendor word".to_owned());
    }
    if description.is_empty() {
        issues.push("the frontmatter description is empty".to_owned());
    } else if description.chars().count() > MAX_DESCRIPTION_LENGTH {
        issues.push(format!("the frontmatter description exceeds {MAX_DESCRIPTION_LENGTH} characters"));
    }
    issues
}