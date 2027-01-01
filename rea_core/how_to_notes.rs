//! How-to notes: the procedure that actually drove one device, on record.
//!
//! Prior art says where a way to drive a device was published. A how-to note
//! says what was done here, in order, with the traps and the command that
//! worked. It is filed per device and per goal, beside the device maps, and
//! it carries the citations of the class's prior art so a reader can trace
//! every step back to a source instead of taking the note on faith.
//!
//! The notes are built from the product's own knowledge first: the citations
//! come from the notes store's prior-art record for the device's class, and
//! the commands a note records are written into the device map so the map and
//! the note cannot drift into two different stories about the same device.
//! REA records a command as data; the agent sends it.

use crate::access_engine::knowledge;
use crate::device_map::{self, CommandEntry, VerificationEntry};
use crate::prior_art;
use crate::study::provenance::utc_timestamp;
use crate::{obj, s, Json};
use crate::Json::*;
use std::path::PathBuf;

/// The tools this lane publishes.
pub const TOOLS: &[&str] = &["record_how_to_note", "read_how_to_notes"];

/// The stable format name of the how-to store document.
pub const FORMAT: &str = "rea-how-to-notes";

/// The revision of the store document shape.
pub const FORMAT_REVISION: u64 = 1;

/// The byte ceiling of one device's how-to document.
const MAX_NOTES_BYTES: usize = 256 * 1024;

/// The most notes one device keeps.
const MAX_NOTES: usize = 32;

/// The most steps one note may carry.
const MAX_STEPS: usize = 64;

/// Where the how-to notes live.
pub fn notes_root() -> PathBuf {
    knowledge::data_root().join("iot").join("how-to")
}

/// The path of one device's how-to document.
pub fn notes_path(device: &str) -> Result<PathBuf, String> {
    device_map::check_device_id(device)?;
    Ok(notes_root().join(format!("{device}.json")))
}

/// One how-to note: a goal, the steps that reached it, the traps, and the
/// commands and checks the device map records from it.
#[derive(Clone, Debug, Default)]
pub struct HowToNote {
    pub goal: String,
    pub steps: Vec<String>,
    pub gotchas: Vec<String>,
    pub auth_steps: Vec<String>,
    pub commands: Vec<CommandEntry>,
    pub verification: Vec<VerificationEntry>,
    /// The citations the class's prior art supplied.
    pub citations: Vec<String>,
    /// Whether the goal was observed to work, as the recorder states it.
    pub goal_reached: bool,
    pub recorded_at: String,
    pub updated_at: String,
}

impl HowToNote {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("goal", s(&self.goal)),
            ("steps", Arr(self.steps.iter().map(|step| s(step)).collect())),
            ("gotchas", Arr(self.gotchas.iter().map(|gotcha| s(gotcha)).collect())),
            ("auth_steps", Arr(self.auth_steps.iter().map(|step| s(step)).collect())),
            (
                "commands",
                Arr(self
                    .commands
                    .iter()
                    .map(|command| {
                        obj(vec![
                            ("name", s(&command.name)),
                            ("wire_form", s(&command.wire_form)),
                            ("expected_response", s(&command.expected_response)),
                        ])
                    })
                    .collect()),
            ),
            (
                "verification",
                Arr(self
                    .verification
                    .iter()
                    .map(|check| {
                        obj(vec![
                            ("name", s(&check.name)),
                            ("check", s(&check.check)),
                            ("expected", s(&check.expected)),
                        ])
                    })
                    .collect()),
            ),
            ("citations", Arr(self.citations.iter().map(|line| s(line)).collect())),
            ("goal_reached", Bool(self.goal_reached)),
            ("recorded_at", s(&self.recorded_at)),
            ("updated_at", s(&self.updated_at)),
        ])
    }

    pub fn from_json(value: &Json) -> Option<HowToNote> {
        let goal = value.get("goal").ok()?.text().ok()?.to_owned();
        if goal.trim().is_empty() {
            return None;
        }
        Some(HowToNote {
            goal,
            steps: texts_of(value, "steps"),
            gotchas: texts_of(value, "gotchas"),
            auth_steps: texts_of(value, "auth_steps"),
            commands: array_of(value, "commands").iter().filter_map(command_from).collect(),
            verification: array_of(value, "verification").iter().filter_map(verification_from).collect(),
            citations: texts_of(value, "citations"),
            goal_reached: value.get("goal_reached").ok().and_then(|item| item.bool().ok()).unwrap_or(false),
            recorded_at: value.get("recorded_at").ok().and_then(|item| item.text().ok()).unwrap_or_default().to_owned(),
            updated_at: value.get("updated_at").ok().and_then(|item| item.text().ok()).unwrap_or_default().to_owned(),
        })
    }
}

fn texts_of(value: &Json, key: &str) -> Vec<String> {
    match value.get(key) {
        Ok(Arr(items)) => items
            .iter()
            .filter_map(|item| item.text().ok().map(|text| text.trim().to_owned()))
            .filter(|text| !text.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn array_of<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    match value.get(key) {
        Ok(Arr(items)) => items.as_slice(),
        _ => &[],
    }
}

fn command_from(value: &Json) -> Option<CommandEntry> {
    let name = value.get("name").ok()?.text().ok()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    Some(CommandEntry {
        name,
        wire_form: value.get("wire_form").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned(),
        expected_response: value
            .get("expected_response")
            .ok()
            .and_then(|item| item.text().ok())
            .unwrap_or("")
            .to_owned(),
    })
}

fn verification_from(value: &Json) -> Option<VerificationEntry> {
    let name = value.get("name").ok()?.text().ok()?.trim().to_owned();
    let check = value.get("check").ok().and_then(|item| item.text().ok()).unwrap_or("").trim().to_owned();
    if name.is_empty() || check.is_empty() {
        return None;
    }
    Some(VerificationEntry {
        name,
        check,
        expected: value.get("expected").ok().and_then(|item| item.text().ok()).unwrap_or("").to_owned(),
    })
}

/// Read every how-to note on file for one device. A document that is absent
/// or damaged reads as no notes, never as an error that stops the product.
pub fn load(device: &str) -> Vec<HowToNote> {
    let Ok(path) = notes_path(device) else { return Vec::new() };
    let Some(document) = knowledge::read_document(&path, MAX_NOTES_BYTES) else {
        return Vec::new();
    };
    if document.get("format").ok().and_then(|item| item.text().ok()) != Some(FORMAT) {
        return Vec::new();
    }
    array_of(&document, "notes").iter().filter_map(HowToNote::from_json).collect()
}

fn store(device: &str, notes: &[HowToNote]) -> Result<PathBuf, String> {
    let path = notes_path(device)?;
    let document = obj(vec![
        ("format", s(FORMAT)),
        ("format_revision", Num(FORMAT_REVISION.to_string())),
        ("device", s(device)),
        ("note_count", Num(notes.len().to_string())),
        ("notes", Arr(notes.iter().map(HowToNote::to_json).collect())),
        ("updated_at", s(&utc_timestamp())),
        (
            "statement",
            s("the how-to notes recorded for this device; each one carries the citations of its class prior art"),
        ),
    ]);
    knowledge::write_document(&path, &document, MAX_NOTES_BYTES)
        .map_err(|reason| format!("the how-to note was not written: {reason}"))?;
    Ok(path)
}

/// The notes reference the plan carries for one device.
pub fn snapshot(device: &str) -> Json {
    let notes = load(device);
    obj(vec![
        ("store", s(&notes_root().display().to_string())),
        ("path", s(&notes_path(device).map(|path| path.display().to_string()).unwrap_or_default())),
        ("note_count", Num(notes.len().to_string())),
        (
            "goals",
            Arr(notes.iter().map(|note| s(&note.goal)).collect()),
        ),
        (
            "notes",
            Arr(notes
                .iter()
                .map(|note| {
                    obj(vec![
                        ("goal", s(&note.goal)),
                        ("goal_reached", Bool(note.goal_reached)),
                        ("step_count", Num(note.steps.len().to_string())),
                        ("command_count", Num(note.commands.len().to_string())),
                        ("citation_count", Num(note.citations.len().to_string())),
                        ("updated_at", s(&note.updated_at)),
                    ])
                })
                .collect()),
        ),
        (
            "statement",
            s("what was done here to reach each goal, with the citations of the prior art it was built on"),
        ),
    ])
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "record_how_to_note" => record_how_to_note(args),
        "read_how_to_notes" => read_how_to_notes(args),
        other => Err(format!("{other} is not provided by the how-to notes lane")),
    }
}

fn text_argument(args: &Json, key: &str) -> Option<String> {
    match args.get(key) {
        Ok(value) => match value.text() {
            Ok(text) => {
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            Err(_) => None,
        },
        Err(_) => None,
    }
}

fn flag_argument(args: &Json, key: &str) -> Option<bool> {
    match args.get(key) {
        Ok(Bool(value)) => Some(*value),
        Ok(Str(raw)) => match raw.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn record_how_to_note(args: &Json) -> Result<Json, String> {
    let device = text_argument(args, "device").ok_or_else(|| "device is required".to_owned())?;
    device_map::check_device_id(&device)?;
    let goal = text_argument(args, "goal").ok_or_else(|| "goal is required".to_owned())?;
    let steps = texts_of(args, "steps");
    if steps.is_empty() {
        return Err("steps is required: a how-to note with no step records nothing".to_owned());
    }
    if steps.len() > MAX_STEPS {
        return Err(format!("the note holds {} steps; the bound is {MAX_STEPS}", steps.len()));
    }
    let gotchas = texts_of(args, "gotchas");
    let auth_steps = texts_of(args, "auth_steps");
    let commands: Vec<CommandEntry> = array_of(args, "commands").iter().filter_map(command_from).collect();
    let verification: Vec<VerificationEntry> =
        array_of(args, "verification").iter().filter_map(verification_from).collect();
    let goal_reached = flag_argument(args, "goal_reached").unwrap_or(false);

    // The citations come from the product's own prior art for this class
    // unless the caller names them itself. A note that cites nothing is kept
    // only when the caller says it knows that.
    let mut citations = texts_of(args, "citations");
    let mut citation_source = "recorded by the caller";
    if citations.is_empty() {
        let class = match device_map::load(&device) {
            Ok(Some(map)) if !map.kind.is_empty() => prior_art::class_id(&map.kind),
            _ => prior_art::class_id(&device),
        };
        if let Some(record) = prior_art::record_for(&class)? {
            if record.is_citable() {
                citations = record.citations();
                citation_source = "the prior-art record for this device class";
            }
        }
    }
    let allow_uncited = flag_argument(args, "allow_uncited").unwrap_or(false);
    if citations.is_empty() && !allow_uncited {
        return Err(
            "the note cites nothing: record three citable sources for this device class with record_prior_art, pass citations, or pass allow_uncited true to keep a note that cites nothing"
                .to_owned(),
        );
    }

    let now = utc_timestamp();
    let mut notes = load(&device);
    let note = HowToNote {
        goal: goal.clone(),
        steps: steps.clone(),
        gotchas,
        auth_steps,
        commands: commands.clone(),
        verification: verification.clone(),
        citations: citations.clone(),
        goal_reached,
        recorded_at: now.clone(),
        updated_at: now.clone(),
    };
    let replacement = match notes.iter().position(|existing| existing.goal.eq_ignore_ascii_case(&goal)) {
        Some(index) => {
            let mut updated = note.clone();
            updated.recorded_at = notes[index].recorded_at.clone();
            notes[index] = updated;
            true
        }
        None => {
            if notes.len() >= MAX_NOTES {
                return Err(format!("the device keeps {MAX_NOTES} how-to notes; this one would be one more"));
            }
            notes.push(note.clone());
            false
        }
    };
    let path = store(&device, &notes)?;

    let mut fields = vec![
        ("tool", s("record_how_to_note")),
        ("device", s(&device)),
        ("goal", s(&goal)),
        ("path", s(&path.display().to_string())),
        ("replaced", Bool(replacement)),
        ("note_count", Num(notes.len().to_string())),
        ("step_count", Num(steps.len().to_string())),
        ("goal_reached", Bool(goal_reached)),
        ("citation_count", Num(citations.len().to_string())),
        ("citation_source", s(citation_source)),
        ("citations", Arr(citations.iter().map(|line| s(line)).collect())),
        ("updated_at", s(&now)),
    ];

    // What the note recorded as data is written into the device map, so the
    // map and the note tell one story about the device.
    let mut map_updated = false;
    if !commands.is_empty() || !verification.is_empty() {
        if let Some(mut map) = device_map::load(&device)? {
            for command in &commands {
                match map.commands.iter_mut().find(|item| item.name.eq_ignore_ascii_case(&command.name)) {
                    Some(existing) => *existing = command.clone(),
                    None => map.commands.push(command.clone()),
                }
            }
            for check in &verification {
                match map.verification.iter_mut().find(|item| item.name.eq_ignore_ascii_case(&check.name)) {
                    Some(existing) => *existing = check.clone(),
                    None => map.verification.push(check.clone()),
                }
            }
            map.evidence.push(device_map::EvidenceItem {
                source: format!("how_to_note:{goal}"),
                detail: format!(
                    "the note records {} step(s), {} command(s) and {} check(s); goal reached: {goal_reached}",
                    steps.len(),
                    commands.len(),
                    verification.len()
                ),
            });
            device_map::store(&map)?;
            map_updated = true;
            fields.push(("map_commands", Num(map.commands.len().to_string())));
            fields.push(("map_verification", Num(map.verification.len().to_string())));
        } else {
            fields.push((
                "map",
                s("no device map is saved for this device; the commands and checks stay in the note until a map exists"),
            ));
        }
    }
    fields.push(("map_updated", Bool(map_updated)));
    Ok(obj(fields))
}

fn read_how_to_notes(args: &Json) -> Result<Json, String> {
    let device = text_argument(args, "device").ok_or_else(|| "device is required".to_owned())?;
    device_map::check_device_id(&device)?;
    let wanted = text_argument(args, "goal");
    let notes = load(&device);
    let matched: Vec<&HowToNote> = notes
        .iter()
        .filter(|note| match &wanted {
            Some(goal) => note.goal.eq_ignore_ascii_case(goal),
            None => true,
        })
        .collect();
    Ok(obj(vec![
        ("tool", s("read_how_to_notes")),
        ("device", s(&device)),
        ("path", s(&notes_path(&device)?.display().to_string())),
        ("note_count", Num(notes.len().to_string())),
        ("matched", Num(matched.len().to_string())),
        ("notes", Arr(matched.iter().map(|note| note.to_json()).collect())),
        (
            "statement",
            s("the notes recorded for this device; each one carries the citations it was built on"),
        ),
    ]))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-howto-{name}"));
            let _ = std::fs::remove_dir_all(&path);
            std::env::set_var("REA_DATA_DIR", &path);
            FixtureRoot { _gate: gate, path }
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            std::env::remove_var("REA_DATA_DIR");
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn digest_of(text: &str) -> String {
        format!("sha256:{}", crate::plist::sha256(text.as_bytes()))
    }

    fn record_prior_art_for(class: &str) {
        let sources: Vec<Json> = ["one", "two", "three"]
            .iter()
            .map(|name| {
                let link = format!("https://{name}.invalid/{class}");
                obj(vec![
                    ("title", s(&format!("{name} write-up for {class}"))),
                    ("link", s(&link)),
                    ("fetched_at", s("2026-12-23T00:00:00Z")),
                    ("digest", s(&digest_of(&link))),
                    ("license", s("MIT")),
                    ("kind", s("documentation")),
                ])
            })
            .collect();
        crate::prior_art::call(
            "record_prior_art",
            &obj(vec![("class", s(class)), ("sources", Arr(sources))]),
        )
        .expect("the prior art is recorded");
    }

    /// A count as the answer carries it: the decimal text of a JSON number, or
    /// the same digits written as text.
    fn count_of(answer: &Json, key: &str) -> String {
        match answer.get(key) {
            Ok(Num(raw)) | Ok(Str(raw)) => raw.clone(),
            Ok(other) => panic!("{key} is not a count: {other:?}"),
            Err(_) => panic!("{key} is absent from the answer"),
        }
    }

    fn saved_map(device: &str, kind: &str) {
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s(device)),
            ("kind", s(kind)),
            ("address", s("127.0.0.1")),
        ]))
        .expect("the map saves");
    }

    #[test]
    fn a_note_is_recorded_with_the_citations_of_the_class_prior_art() {
        let _root = FixtureRoot::new("record");
        saved_map("fixture-tv", "fixture-tv");
        record_prior_art_for("fixture-tv");
        let answer = record_how_to_note(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set the input to the console")),
            (
                "steps",
                Arr(vec![
                    s("read the address the device announced"),
                    s("obtain the token from the device menu"),
                    s("send the input command over the secured port"),
                ]),
            ),
            ("gotchas", Arr(vec![s("the device sleeps after a minute of no traffic")])),
            ("goal_reached", Bool(true)),
        ]))
        .expect("the note is recorded");
        assert_eq!(count_of(&answer, "citation_count"), "3");
        assert_eq!(
            answer.get("citation_source").unwrap().text().unwrap(),
            "the prior-art record for this device class"
        );
        assert_eq!(answer.get("goal_reached").unwrap(), &Bool(true));
        assert_eq!(count_of(&answer, "note_count"), "1");
        let notes = load("fixture-tv");
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].steps.len(), 3);
        assert_eq!(notes[0].citations.len(), 3);
        assert!(notes[0].citations[0].contains("https://one.invalid/fixture-tv"));
        // The plan's notes reference sees it.
        let snapshot = snapshot("fixture-tv");
        assert_eq!(count_of(&snapshot, "note_count"), "1");
        assert_eq!(snapshot.get("goals").unwrap().array().unwrap()[0].text().unwrap(), "set the input to the console");
    }

    #[test]
    fn a_note_that_cites_nothing_is_refused_unless_the_caller_says_so() {
        let _root = FixtureRoot::new("uncited");
        saved_map("fixture-hub", "fixture-hub");
        let refused = record_how_to_note(&obj(vec![
            ("device", s("fixture-hub")),
            ("goal", s("switch the hub on")),
            ("steps", Arr(vec![s("press the button")])),
        ]))
        .expect_err("a note that cites nothing is refused");
        assert!(refused.contains("record_prior_art"), "{refused}");
        assert!(load("fixture-hub").is_empty(), "nothing was written");
        let kept = record_how_to_note(&obj(vec![
            ("device", s("fixture-hub")),
            ("goal", s("switch the hub on")),
            ("steps", Arr(vec![s("press the button")])),
            ("allow_uncited", Bool(true)),
        ]))
        .expect("a note kept on the caller's word is written");
        assert_eq!(count_of(&kept, "citation_count"), "0");
        assert_eq!(kept.get("goal_reached").unwrap(), &Bool(false), "an unstated goal is not reported as reached");
    }

    #[test]
    fn the_commands_and_checks_a_note_records_are_written_into_the_device_map() {
        let _root = FixtureRoot::new("map");
        saved_map("fixture-tv", "fixture-tv");
        record_prior_art_for("fixture-tv");
        let answer = record_how_to_note(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set the input to the console")),
            ("steps", Arr(vec![s("open the secured port and send the input command")])),
            (
                "commands",
                Arr(vec![obj(vec![
                    ("name", s("set-input")),
                    ("wire_form", s("PUT /input {\"source\":\"console\"}")),
                    ("expected_response", s("200 with the selected source")),
                ])]),
            ),
            (
                "verification",
                Arr(vec![obj(vec![
                    ("name", s("identity-answer")),
                    ("check", s("GET /identity on the secured port")),
                    ("expected", s("the device model name in the answer")),
                ])]),
            ),
            ("goal_reached", Bool(true)),
        ]))
        .expect("the note is recorded");
        assert_eq!(answer.get("map_updated").unwrap(), &Bool(true));
        assert_eq!(count_of(&answer, "map_commands"), "1");
        let map = device_map::load("fixture-tv").expect("the map loads").expect("the map is there");
        assert_eq!(map.commands.len(), 1);
        assert_eq!(map.commands[0].name, "set-input");
        assert!(map.commands[0].wire_form.contains("PUT /input"));
        assert_eq!(map.verification.len(), 1);
        assert!(map.evidence.iter().any(|item| item.source.starts_with("how_to_note:")));
        // Recording the same goal again replaces the note and does not add a
        // second copy of the command.
        let again = record_how_to_note(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("set the input to the console")),
            ("steps", Arr(vec![s("open the secured port and send the corrected input command")])),
            (
                "commands",
                Arr(vec![obj(vec![
                    ("name", s("set-input")),
                    ("wire_form", s("PUT /input {\"source\":\"console\",\"retry\":true}")),
                ])]),
            ),
            ("goal_reached", Bool(true)),
        ]))
        .expect("the corrected note is recorded");
        assert_eq!(again.get("replaced").unwrap(), &Bool(true));
        assert_eq!(count_of(&again, "note_count"), "1");
        let map = device_map::load("fixture-tv").unwrap().unwrap();
        assert_eq!(map.commands.len(), 1, "the map command was updated in place");
        assert!(map.commands[0].wire_form.contains("retry"));
        assert_eq!(map.verification.len(), 1, "a check the note did not repeat is kept on the map");
    }

    #[test]
    fn reading_the_notes_of_a_device_that_has_none_answers_with_zero() {
        let _root = FixtureRoot::new("read");
        let answer = read_how_to_notes(&obj(vec![("device", s("fixture-unknown"))])).expect("the read answers");
        assert_eq!(count_of(&answer, "note_count"), "0");
        assert_eq!(count_of(&answer, "matched"), "0");
        assert_eq!(answer.get("notes").unwrap().array().unwrap().len(), 0);
        assert_eq!(count_of(&snapshot("fixture-unknown"), "note_count"), "0");
    }

    #[test]
    fn a_note_needs_a_goal_and_a_step() {
        let _root = FixtureRoot::new("validate");
        let no_goal = record_how_to_note(&obj(vec![
            ("device", s("fixture-tv")),
            ("steps", Arr(vec![s("do the thing")])),
        ]))
        .expect_err("a note with no goal is refused");
        assert!(no_goal.contains("goal is required"), "{no_goal}");
        let no_steps = record_how_to_note(&obj(vec![
            ("device", s("fixture-tv")),
            ("goal", s("switch on")),
            ("steps", Arr(Vec::new())),
        ]))
        .expect_err("a note with no step is refused");
        assert!(no_steps.contains("steps is required"), "{no_steps}");
        let bad_device = record_how_to_note(&obj(vec![
            ("device", s("../escape")),
            ("goal", s("switch on")),
            ("steps", Arr(vec![s("one step")])),
        ]))
        .expect_err("a device name that is a path is refused");
        assert!(bad_device.contains("device id"), "{bad_device}");
    }
}
