//! Exercise diagnostic capture and retry isolation using only this fixture as a child.
#![allow(dead_code, unused_imports)]
extern crate self as rea_native;
include!("../core/lib.rs");

/// `core/rea_tool.rs` reaches the REA core through `rea_native::exchange`. This
/// fixture exercises diagnostic capture, output budgets and retry isolation, and it
/// never drives an REA RPC peer, so the core is linked against a stub that returns no
/// result. Any RPC reached from here fails loudly through `take_result` ("REA core
/// returned no result") instead of fabricating a reply.
pub fn exchange(_: &std::path::Path, _: &str) -> String { String::new() }

#[path = "twin/check_report.rs"]
mod check_report;

fn main() {
    use std::{fs, io::Write, process::Command, time::{Duration, Instant}};
    let exe = std::env::current_exe().unwrap();
    if matches!(exe.file_stem().and_then(|s| s.to_str()), Some("powershell" | "sh")) {
        println!("fixture diagnostic");
        std::process::exit(if std::env::var_os("RLLM_FIXTURE_FAIL").is_some() { 17 } else { 0 });
    }
    match std::env::args().nth(1).as_deref() {
        Some("binary") => {
            std::io::stdout().write_all(&[0, 255, 42]).unwrap();
            eprint!("ab");
            return;
        }
        Some("stall") => { std::thread::sleep(Duration::from_secs(20)); return; }
        _ => {}
    }
    let capture = |mode: &str, ms, remaining: &mut usize| {
        let mut child = Command::new(&exe);
        child.arg(mode);
        workspace_command::checked_output(child, Instant::now() + Duration::from_millis(ms), remaining)
    };
    let mut remaining = 7;
    let mut checks = 0usize;
    assert_eq!(capture("binary", 3000, &mut remaining).unwrap(), (vec![0, 255, 42], b"ab".to_vec()));
    checks += 1;
    assert_eq!(remaining, 2);
    checks += 1;
    assert!(capture("binary", 3000, &mut remaining).unwrap_err().contains("budget"));
    checks += 1;
    let start = Instant::now();
    assert!(capture("stall", 175, &mut 30).unwrap_err().contains("deadline"));
    checks += 1;
    assert!(start.elapsed() < Duration::from_secs(3));
    checks += 1;

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let temp = std::env::temp_dir().join(format!("rllm-collection-{}-{stamp}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let shell = temp.join(if cfg!(windows) { "powershell.exe" } else { "sh" });
    fs::copy(&exe, shell).unwrap();
    std::env::set_var("PATH", &temp);
    std::env::remove_var("RLLM_FIXTURE_FAIL");
    let root = temp.join("evidence");
    assert!(owner_software::inspect(&obj(vec![("transport", s("local"))])).unwrap_err().contains("path"));
    checks += 1;
    let args = obj(vec![("transport", s("local")), ("path", s(root.to_str().unwrap()))]);
    let first = owner_software::inspect(&args).unwrap();
    let first_root = std::path::Path::new(rea_owned::text(&first, "root"));
    assert_eq!(first_root.parent(), Some(root.as_path()));
    checks += 1;
    fs::write(first_root.join("old.txt"), "stale artifact").unwrap();
    std::env::set_var("RLLM_FIXTURE_FAIL", "1");
    assert!(owner_software::inspect(&args).unwrap_err().contains("17"));
    checks += 1;
    std::env::remove_var("RLLM_FIXTURE_FAIL");
    let retry = owner_software::inspect(&args).unwrap();
    let listing = fs::read_to_string(rea_owned::text(&retry, "inventory_path")).unwrap();
    assert!(listing.contains("packages.txt") && !listing.contains("old.txt"));
    checks += 1;
    assert!(first_root.join("old.txt").is_file());
    checks += 1;
    fs::remove_dir_all(temp).unwrap();
    println!("Verified binary evidence, shared output limit, stalled process, failed collection and isolated retry.");
    check_report::publish_count("collection_process", checks);
}
