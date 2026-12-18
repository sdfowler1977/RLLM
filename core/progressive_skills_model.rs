//! Category registry and resident skill text.
//!
//! The registry is forty empty categories. The owner fills files later.
//! This model does no I/O. The caller passes bytes after the path check.
//! A load keeps one file. Unload drops it. The context note names only
//! files that are still loaded.

pub const MAX_FILE_BYTES: usize = 32 * 1024;
pub const MAX_LOADED: usize = 8;
pub const MAX_RESIDENT_BYTES: usize = MAX_LOADED * MAX_FILE_BYTES;
pub const MAX_NAME: usize = 64;
pub const MAX_ROOT: usize = 512;
pub const MAX_SUMMARY: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Category {
    pub id: &'static str,
    pub summary: &'static str,
}

pub const CATEGORIES: &[Category] = &[
    Category { id: "access-review", summary: "Who can reach each recorded system, as the owner wrote it down." },
    Category { id: "asset-inventory", summary: "Hosts, applications, and owners already recorded." },
    Category { id: "backup-inventory", summary: "Where backups are recorded to live." },
    Category { id: "baseline-capture", summary: "How to store a before image of an owned system." },
    Category { id: "build-notes", summary: "How a build was observed, including the command and the result." },
    Category { id: "certificate-inventory", summary: "Certificate subjects and dates already recorded." },
    Category { id: "change-window", summary: "Maintenance windows the owner recorded." },
    Category { id: "classification-notes", summary: "How the owner labels recorded data." },
    Category { id: "cloud-inventory", summary: "Cloud accounts and regions already recorded." },
    Category { id: "communication-notes", summary: "Who should be told, and when, as the owner recorded it." },
    Category { id: "config-review", summary: "How to compare a saved configuration with a saved baseline." },
    Category { id: "container-inventory", summary: "Images and clusters already recorded." },
    Category { id: "control-notes", summary: "How an observation maps to a control the owner named." },
    Category { id: "dependency-inventory", summary: "Libraries and versions already recorded." },
    Category { id: "diff-notes", summary: "How to describe a difference between two saved artifacts." },
    Category { id: "directory-inventory", summary: "Directory objects and owners already recorded." },
    Category { id: "endpoint-inventory", summary: "Machines already recorded." },
    Category { id: "evidence-capture", summary: "How to keep an observation together with its source." },
    Category { id: "exception-register", summary: "Exceptions the owner recorded, and who accepted them." },
    Category { id: "finding-notes", summary: "How to write a finding from evidence already in hand." },
    Category { id: "handoff-notes", summary: "What the next person needs from the recorded work." },
    Category { id: "identity-inventory", summary: "Accounts and groups already recorded." },
    Category { id: "lesson-notes", summary: "What to reuse next time, from work already finished." },
    Category { id: "log-review", summary: "How to read a saved log." },
    Category { id: "name-records", summary: "DNS names and host names already recorded." },
    Category { id: "network-map", summary: "Recorded paths between owned systems." },
    Category { id: "patch-inventory", summary: "Package versions already recorded." },
    Category { id: "report-notes", summary: "How to assemble a report from recorded notes." },
    Category { id: "reproduction-notes", summary: "How to describe an evidence-only replay of a saved result." },
    Category { id: "retention-notes", summary: "How long the owner keeps each kind of note." },
    Category { id: "scope-record", summary: "What this work is allowed to observe." },
    Category { id: "secret-handling", summary: "Keep secrets out of skill text and out of notes." },
    Category { id: "service-inventory", summary: "Listeners and protocols already observed." },
    Category { id: "source-layout", summary: "Where the owner keeps source for this workspace." },
    Category { id: "test-evidence", summary: "Where test output was saved." },
    Category { id: "timeline-notes", summary: "Observations in the order they were recorded." },
    Category { id: "tool-limits", summary: "What this session will not run." },
    Category { id: "traffic-notes", summary: "How to read a saved capture." },
    Category { id: "web-observations", summary: "Pages and headers already recorded." },
    Category { id: "workspace-layout", summary: "Where this workspace keeps its notes." },
];

pub fn category(id: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|item| item.id == id)
}

/// One relative path, `category/name`, or a refusal.
/// The name is a single markdown file name. Parent segments and extra
/// slashes never become a path.
pub fn relative_path(category_id: &str, name: &str) -> Result<String, String> {
    let Some(item) = category(category_id) else {
        return Err("Unknown skill category".into());
    };
    skill_name(name)?;
    Ok(format!("{}/{}", item.id, name))
}

fn skill_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME || name.contains('\0') {
        return Err(format!("Skill name must contain 1–{MAX_NAME} bytes"));
    }
    if !name.ends_with(".md") {
        return Err("Skill name must be one markdown file name".into());
    }
    let stem = &name[..name.len() - 3];
    if stem.is_empty() || stem.starts_with('-') || stem.ends_with('-') || stem.contains("--") || stem.contains('.') || stem.contains('/') || stem.contains('\\') {
        return Err("Skill name must be one markdown file name".into());
    }
    let mut chars = stem.chars();
    let Some(first) = chars.next() else {
        return Err("Skill name must be one markdown file name".into());
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err("Skill name must be one markdown file name".into());
    }
    if !chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_') {
        return Err("Skill name must be one markdown file name".into());
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skill {
    pub category: String,
    pub name: String,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shelf {
    loaded: Vec<Skill>,
}

impl Shelf {
    pub fn new() -> Self {
        Self { loaded: Vec::new() }
    }

    pub fn list_loaded(&self) -> &[Skill] {
        &self.loaded
    }

    /// This shelf never opens a review dialog. Permission mode is decided
    /// by the caller.
    pub fn creates_pending(&self) -> bool {
        false
    }

    pub fn context_note(&self) -> String {
        if self.loaded.is_empty() {
            return String::new();
        }
        let mut note = String::from("Loaded skill files:\n");
        for skill in &self.loaded {
            note.push_str(&skill.category);
            note.push('/');
            note.push_str(&skill.name);
            note.push(' ');
            note.push_str(&skill.text.len().to_string());
            note.push_str(" bytes\n");
        }
        note
    }

    pub fn load(&mut self, category_id: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        let path = relative_path(category_id, name)?;
        let (category_id, name) = path.split_once('/').ok_or_else(|| "Skill path is not valid".to_string())?;
        if bytes.is_empty() || bytes.len() > MAX_FILE_BYTES || bytes.contains(&0) {
            return Err(format!("Skill file must be 1–{MAX_FILE_BYTES} bytes of text"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| format!("Skill file must be 1–{MAX_FILE_BYTES} bytes of text"))?;
        let existing = self.loaded.iter().position(|skill| skill.category == category_id && skill.name == name);
        let kept: usize = self
            .loaded
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(*index) != existing)
            .map(|(_, skill)| skill.text.len())
            .sum();
        if kept + text.len() > MAX_RESIDENT_BYTES {
            return Err("Loaded skills are at the resident byte bound".into());
        }
        let count = if existing.is_some() { self.loaded.len() } else { self.loaded.len() + 1 };
        if count > MAX_LOADED {
            return Err("Loaded skills are at the resident count bound".into());
        }
        let skill = Skill {
            category: category_id.to_string(),
            name: name.to_string(),
            text: text.to_string(),
        };
        if let Some(index) = existing {
            self.loaded[index] = skill;
        } else {
            self.loaded.push(skill);
        }
        Ok(())
    }

    pub fn unload(&mut self, category_id: &str, name: &str) -> Result<(), String> {
        relative_path(category_id, name)?;
        let Some(index) = self.loaded.iter().position(|skill| skill.category == category_id && skill.name == name) else {
            return Err("That skill is not loaded".into());
        };
        self.loaded.remove(index);
        Ok(())
    }
}

pub fn action_reads_only(action: &str) -> bool {
    matches!(action, "categories" | "list_loaded" | "note")
}

