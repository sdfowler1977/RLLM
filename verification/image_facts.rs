//! Verification twin for local image facts.
//!
//! The real wrapper is core/image_facts.rs. This file is the parent that
//! wrapper expects. Image bytes stay under the lane scratch directory.
#![allow(dead_code)]

include!("assess_json.rs");

#[path = "../core/risk_guard_model.rs"]
mod risk_guard_model;

#[path = "../core/permissions.rs"]
mod permissions;

#[path = "../core/image_facts.rs"]
mod image_facts;

#[path = "../core/image_facts_model.rs"]
mod image_facts_model;

mod harness_rules {
    use super::*;

    pub(super) fn check(st: &Json, tool: &str, args: &Json, _model_origin: bool) -> Result<()> {
        permissions::check(st, tool)?;
        risk_guard::gate(st, tool, args)?;
        Ok(())
    }

    pub(super) fn readonly(tool: &str, args: &Json) -> bool {
        if tool == image_facts::TOOL {
            return image_facts::read_only(args);
        }
        false
    }

    pub(super) fn review_required(_st: &Json, _call: &Json) -> bool {
        false
    }
}

fn yolo_probe(permission_mode: &str, _action: &str) -> bool {
    match permission_mode {
        "yolo" | "limited" => true,
        _ => false,
    }
}

fn proposal(action: &str) -> Json {
    obj(vec![("tool", s(image_facts::TOOL)), ("args", obj(vec![("action", s(action))]))])
}

fn scratch_dir() -> String {
    match std::env::var("TMPDIR") {
        Ok(dir) if !dir.is_empty() && dir != "/tmp" && !dir.starts_with("/tmp/") => dir,
        _ => "../scratch/tmp".into(),
    }
}

fn absolute_dir(path: &str) -> String {
    std::fs::create_dir_all(path).unwrap();
    std::fs::canonicalize(path).unwrap().to_string_lossy().into_owned()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(data.len() as u32).to_be_bytes());
    body.extend_from_slice(kind);
    body.extend_from_slice(data);
    let sum = crc32(&body[4..]);
    body.extend_from_slice(&sum.to_be_bytes());
    body
}

fn png_size(width: u32, height: u32) -> Vec<u8> {
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut text = b"Label".to_vec();
    text.push(0);
    text.extend_from_slice(b"plant-mark");
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend(chunk(b"IHDR", &ihdr));
    bytes.extend(chunk(b"tEXt", &text));
    bytes.extend(chunk(b"zTXt", b"zip"));
    bytes.extend(chunk(b"IEND", &[]));
    bytes
}

fn sample_png() -> Vec<u8> {
    png_size(2, 3)
}

#[test]
fn permission_probe_matches_the_mode_contract() {
    assert!(yolo_probe("yolo", "facts"));
    assert!(yolo_probe("yolo", "solve"));
    assert!(yolo_probe("limited", "facts"));
    assert!(!yolo_probe("review", "facts"));
    assert!(image_facts_model::stands_down("yolo", "facts"));
    assert!(!image_facts_model::prompts("yolo", "solve"));
    assert!(image_facts_model::refuse_challenge("solve", "").is_err());
}

#[test]
fn execute_returns_local_image_facts_and_refuses_challenge_solving() {
    let rejected = image_facts::validate(&Null).unwrap_err();
    assert_eq!(rejected, "Image arguments must be an object");
    let mut st = obj(vec![("permission_mode", s("yolo"))]);
    let refused = image_facts::execute(
        &mut st,
        &obj(vec![("action", s("solve")), ("path", s("missing.png"))]),
        false,
    )
    .unwrap_err();
    assert!(refused.contains("Challenge solving is refused"));
    quiet(&st);
    let intent = image_facts::execute(
        &mut st,
        &obj(vec![("action", s("facts")), ("path", s("missing.png")), ("intent", s("solve the challenge"))]),
        false,
    )
    .unwrap_err();
    assert!(intent.contains("Challenge solving is refused"));
    quiet(&st);
    let dir = absolute_dir(&scratch_dir());
    let path = std::path::Path::new(&dir).join("image_facts_execute.png").to_string_lossy().into_owned();
    std::fs::write(&path, sample_png()).unwrap();
    let facts = image_facts::execute(
        &mut st,
        &obj(vec![("action", s("facts")), ("path", s(&path))]),
        false,
    )
    .unwrap();
    quiet(&st);
    let doc = parse(&facts).unwrap();
    assert_eq!(text(&doc, "format"), "png");
    assert_eq!(get(&doc, "width"), &Num("2".into()));
    assert_eq!(get(&doc, "height"), &Num("3".into()));
    assert_eq!(get(&doc, "compressed_text"), &Num("1".into()));
    let texts = array(&doc, "text");
    assert!(texts.iter().any(|item| text(item, "keyword") == "Label" && text(item, "value") == "plant-mark"));
    let _ = std::fs::remove_file(&path);
    risk_guard::gate(&st, image_facts::TOOL, &obj(vec![("action", s("facts")), ("path", s(&path))])).expect("the guard does not block");
    quiet(&st);
}

#[test]
fn relative_path_is_read_from_the_workspace_root_not_the_working_directory() {
    let scratch = absolute_dir(&scratch_dir());
    let workspace = std::path::Path::new(&scratch).join("image_facts_workspace");
    let working = std::path::Path::new(&scratch).join("image_facts_working");
    std::fs::create_dir_all(workspace.join("pics")).unwrap();
    std::fs::create_dir_all(working.join("pics")).unwrap();
    let workspace_file = workspace.join("pics").join("mark.png");
    let working_file = working.join("pics").join("mark.png");
    std::fs::write(&workspace_file, png_size(1, 1)).unwrap();
    std::fs::write(&working_file, png_size(9, 8)).unwrap();
    let previous = std::env::current_dir().unwrap();
    std::env::set_current_dir(&working).unwrap();
    let root = workspace.to_string_lossy().into_owned();
    let mut st = obj(vec![
        ("permission_mode", s("yolo")),
        ("approval_root", s(&root)),
    ]);
    let facts = image_facts::execute(
        &mut st,
        &obj(vec![("action", s("facts")), ("path", s("pics/mark.png"))]),
        false,
    );
    std::env::set_current_dir(&previous).unwrap();
    let facts = facts.unwrap();
    quiet(&st);
    let doc = parse(&facts).unwrap();
    assert_eq!(get(&doc, "width"), &Num("1".into()), "{facts}");
    assert_eq!(get(&doc, "height"), &Num("1".into()), "{facts}");
    let escaped = image_facts::execute(
        &mut st,
        &obj(vec![("action", s("facts")), ("path", s("../mark.png"))]),
        false,
    )
    .unwrap_err();
    assert!(escaped.contains("workspace"), "{escaped}");
    let mut missing_root = obj(vec![("permission_mode", s("yolo"))]);
    let no_root = image_facts::execute(
        &mut missing_root,
        &obj(vec![("action", s("facts")), ("path", s("pics/mark.png"))]),
        false,
    )
    .unwrap_err();
    assert!(no_root.contains("workspace"), "{no_root}");
    let _ = std::fs::remove_file(&workspace_file);
    let _ = std::fs::remove_file(&working_file);
}

#[test]
fn yolo_stands_down_through_the_real_permission_check() {
    let yolo = obj(vec![("permission_mode", s("yolo"))]);
    let limited = obj(vec![("permission_mode", s("limited"))]);
    let review = obj(vec![("permission_mode", s("review"))]);
    for action in ["facts", "solve"] {
        let call = proposal(action);
        assert!(!harness_rules::review_required(&yolo, &call), "{action}");
        assert!(permissions::stands_down(&yolo, &call), "{action}");
        assert!(permissions::stands_down(&limited, &call), "{action}");
        assert!(!permissions::stands_down(&review, &call), "{action}");
        quiet(&yolo);
    }
    assert!(risk_guard::ordinary_tool_stands_down("yolo"));
    assert!(!risk_guard::ordinary_tool_stands_down("review"));
}

fn main() {}
