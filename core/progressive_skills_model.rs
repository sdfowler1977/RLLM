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

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"Record the host name and the clock time.\n";

    fn forbidden(text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        ["webshell", "postexploit", "kerberos", "shellcode", "exploit", "payload"]
            .iter()
            .any(|word| lower.contains(word))
    }

    fn category_id_ok(id: &str) -> bool {
        if id.is_empty() || id.len() > 64 || id.starts_with('-') || id.ends_with('-') || id.contains("--") {
            return false;
        }
        let mut chars = id.chars();
        let Some(first) = chars.next() else { return false };
        if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
            return false;
        }
        chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    }

    #[test]
    fn category_list() {
        assert_eq!(CATEGORIES.len(), 40);
        let ids: Vec<_> = CATEGORIES.iter().map(|item| item.id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        let mut unique = sorted.clone();
        unique.dedup();
        assert_eq!(unique.len(), ids.len());
        for item in CATEGORIES {
            assert!(category_id_ok(item.id), "{}", item.id);
            assert!(!item.summary.is_empty() && item.summary.len() <= MAX_SUMMARY, "{}", item.id);
            assert!(!forbidden(item.id), "{}", item.id);
            assert!(!forbidden(item.summary), "{}", item.summary);
            assert!(category(item.id).is_some());
        }
        assert!(category("not-a-category").is_none());
    }

    #[test]
    fn load_within_bounds() {
        let mut shelf = Shelf::new();
        let saved = shelf.clone();
        assert!(shelf.load("scope-record", "owner-scope.md", b"").is_err());
        assert_eq!(shelf, saved);
        assert!(shelf.load("scope-record", "owner-scope.md", b"\xff").is_err());
        assert_eq!(shelf, saved);
        assert!(shelf.load("scope-record", "owner-scope.md", b"bad\0text").is_err());
        assert_eq!(shelf, saved);
        let too_big = vec![b'a'; MAX_FILE_BYTES + 1];
        assert!(shelf.load("scope-record", "owner-scope.md", &too_big).is_err());
        assert_eq!(shelf, saved);

        let exact = vec![b'x'; MAX_FILE_BYTES];
        shelf.load("scope-record", "owner-scope.md", &exact).unwrap();
        assert_eq!(shelf.list_loaded().len(), 1);
        assert_eq!(shelf.list_loaded()[0].text.len(), MAX_FILE_BYTES);

        shelf.load("scope-record", "owner-scope.md", SAMPLE).unwrap();
        assert_eq!(shelf.list_loaded().len(), 1);
        assert_eq!(shelf.list_loaded()[0].text, "Record the host name and the clock time.\n");
        let note = shelf.context_note();
        assert!(note.contains("scope-record/owner-scope.md"));
        assert!(!note.contains("asset-inventory"));

        for index in 1..MAX_LOADED {
            let name = format!("note-{index}.md");
            shelf.load("evidence-capture", &name, SAMPLE).unwrap();
        }
        assert_eq!(shelf.list_loaded().len(), MAX_LOADED);
        let full = shelf.clone();
        let err = shelf.load("evidence-capture", "note-extra.md", SAMPLE).unwrap_err();
        assert!(err.contains("count"), "{err}");
        assert_eq!(shelf, full);
    }

    #[test]
    fn traversal_refused() {
        let mut shelf = Shelf::new();
        shelf.load("scope-record", "owner-scope.md", SAMPLE).unwrap();
        let before = shelf.clone();
        let bad = [
            ("../scope-record", "owner-scope.md"),
            ("scope-record/../access-review", "owner-scope.md"),
            ("/scope-record", "owner-scope.md"),
            ("scope-record", "../secret.md"),
            ("scope-record", "..\\secret.md"),
            ("scope-record", "/etc/passwd.md"),
            ("scope-record", "a/b.md"),
            ("scope-record", "a\\b.md"),
            ("scope-record", "..md"),
            ("scope-record", ".note.md"),
            ("scope-record", "Note.md"),
            ("scope-record", "note..md"),
            ("scope-record", "note.md.md"),
            ("scope-record", ""),
            ("scope-record", "note.md\0"),
            ("", "owner-scope.md"),
            ("not-a-category", "owner-scope.md"),
        ];
        for (category_id, name) in bad {
            assert!(shelf.load(category_id, name, SAMPLE).is_err(), "{category_id} {name}");
            assert_eq!(shelf, before);
            assert!(relative_path(category_id, name).is_err(), "{category_id} {name}");
        }
        assert_eq!(shelf.list_loaded().len(), 1);
        assert!(shelf.context_note().contains("scope-record/owner-scope.md"));
    }

    #[test]
    fn unload() {
        let mut shelf = Shelf::new();
        shelf.load("scope-record", "owner-scope.md", SAMPLE).unwrap();
        shelf.load("evidence-capture", "source-note.md", b"Keep the source next to the observation.\n").unwrap();
        assert!(shelf.context_note().contains("scope-record/owner-scope.md"));
        assert!(shelf.context_note().contains("evidence-capture/source-note.md"));
        shelf.unload("scope-record", "owner-scope.md").unwrap();
        assert_eq!(shelf.list_loaded().len(), 1);
        assert_eq!(shelf.list_loaded()[0].name, "source-note.md");
        assert!(!shelf.context_note().contains("scope-record/owner-scope.md"));
        assert!(shelf.context_note().contains("evidence-capture/source-note.md"));
        let kept = shelf.clone();
        assert!(shelf.unload("scope-record", "owner-scope.md").is_err());
        assert!(shelf.unload("scope-record", "../owner-scope.md").is_err());
        assert_eq!(shelf, kept);
        shelf.unload("evidence-capture", "source-note.md").unwrap();
        assert!(shelf.list_loaded().is_empty());
        assert!(shelf.context_note().is_empty());
    }

    #[test]
    fn list_loaded() {
        let mut shelf = Shelf::new();
        assert!(shelf.list_loaded().is_empty());
        assert!(shelf.context_note().is_empty());
        shelf.load("scope-record", "owner-scope.md", SAMPLE).unwrap();
        shelf.load("log-review", "saved-log.md", b"Read the saved log from the top.\n").unwrap();
        shelf.load("timeline-notes", "order.md", b"Keep observations in recorded order.\n").unwrap();
        let loaded = shelf.list_loaded();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].category, "scope-record");
        assert_eq!(loaded[1].name, "saved-log.md");
        assert_eq!(loaded[2].category, "timeline-notes");
        let note = shelf.context_note();
        assert!(note.contains("scope-record/owner-scope.md"));
        assert!(note.contains("log-review/saved-log.md"));
        assert!(note.contains("timeline-notes/order.md"));
        assert!(!note.contains("asset-inventory"));
        assert!(!note.contains("workspace-layout"));
        assert_eq!(note.matches("bytes").count(), 3);
    }

    #[test]
    fn yolo_stands_down() {
        let mut shelf = Shelf::new();
        assert!(!shelf.creates_pending());
        shelf.load("scope-record", "owner-scope.md", SAMPLE).unwrap();
        assert_eq!(shelf.list_loaded().len(), 1);
        assert!(!shelf.creates_pending());
        assert!(!action_reads_only("load"));
        assert!(action_reads_only("list_loaded"));
        // Same branch as permissions::stands_down for a tool that did not
        // request review. A mutating load creates no pending dialog, so
        // YOLO stands down. Limited stands down only for a read.
        let stands_down = |mode: &str, pending: bool, read_only: bool| {
            if pending {
                return false;
            }
            match mode {
                "yolo" => true,
                "limited" => read_only,
                _ => false,
            }
        };
        assert!(stands_down("yolo", shelf.creates_pending(), action_reads_only("load")));
        assert!(!stands_down("review", shelf.creates_pending(), action_reads_only("load")));
        assert!(!stands_down("limited", shelf.creates_pending(), action_reads_only("load")));
        assert!(stands_down("limited", false, action_reads_only("note")));
        assert!(!stands_down("yolo", true, false));
    }
}
