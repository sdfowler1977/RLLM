//! Exercise the update cache with synthetic release feeds and private temporary files.
#![allow(dead_code, unused_imports)]
extern crate self as rea_native;
include!("../core/lib.rs");

/// `core/rea_tool.rs` reaches the REA core through `rea_native::exchange`. This
/// fixture exercises the update cache and the local walk diagnostic, and it never
/// drives an REA RPC peer, so the core is linked against a stub that returns no result.
/// Any RPC reached from here fails loudly through `take_result` ("REA core returned
/// no result") instead of fabricating a reply.
pub fn exchange(_: &std::path::Path, _: &str) -> String { String::new() }

#[path = "twin/check_report.rs"]
mod check_report;

fn main() {
    use release_update::{Cache, FEED};
    use std::{fs, path::Path, time::{SystemTime, UNIX_EPOCH}};
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("rllm-update-test-{}-{stamp}", std::process::id()));
    let mut checks = 0usize;
    for (os, prefix, first, second) in [
        ("android", "Android-Lab", "RLLM-Lab-100.apk", "RLLM-Lab-101.apk"),
        ("windows", "Windows-Desktop", "RLLM-Setup-x64.exe", "RLLM-Setup-x64.exe"),
        ("linux", "Linux-Desktop", "RLLM-Desktop-linux-x86_64", "RLLM-Desktop-linux-x86_64"),
    ] {
        let directory = root.join(os);
        let c = Cache { directory: &directory, os, arch: "x86_64", floor: "", version: 99 };
        let mut held = c.lock().unwrap();
        let mut stage = |name: &str, stamp: &str, payload: &[u8]| {
            let digest = rea_owned::digest(payload);
            let feed = format!(r#"[{{"draft":false,"prerelease":false,"tag_name":"RLLM__{prefix}__{stamp}","assets":[{{"name":"{name}","size":{},"digest":"sha256:{digest}"}}]}}]"#, payload.len());
            c.stage(&mut held, |url, _, sink| sink.write_all(if url == FEED { feed.as_bytes() } else { payload }).map_err(|e| e.to_string())).unwrap();
            c.ready().unwrap().unwrap()
        };
        let user_file = directory.join(first);
        fs::write(&user_file, b"keep unrelated file").unwrap();
        let (old, old_release) = stage(first, "2026-12-01__00-00-00Z", b"first payload");
        c.accepted(&old_release).unwrap();
        c.clean().unwrap();
        assert!(old.is_file(), "installation was only offered");
        checks += 1;
        let (next, next_release) = stage(second, "2026-12-02__00-00-00Z", b"second payload");
        drop(stage);
        assert!(!old.exists() && next.is_file());
        checks += 1;
        c.accepted(&next_release).unwrap();
        fs::write(directory.join("download.part"), b"incomplete").unwrap();
        let installed = Cache { version: 101, floor: "2026-12-02__00-00-00Z", ..c };
        installed.clean().unwrap();
        let downloads = root.join(format!("{os}-downloads"));
        fs::create_dir(&downloads).unwrap();
        let duplicate = match first.rsplit_once('.') {
            Some((stem, ext)) => format!("{stem} (1).{ext}"),
            None => format!("{first} (1)"),
        };
        fs::write(downloads.join(&duplicate), b"first payload").unwrap();
        fs::write(downloads.join(first), b"other payload").unwrap();
        let feed = format!(r#"[{{"draft":false,"prerelease":false,"tag_name":"{}","assets":[{{"name":"{}","size":{},"digest":"sha256:{}"}}]}}]"#,old_release.tag,first,old_release.size,old_release.digest);
        installed.stage_with_downloads(&mut held, |url,_,sink| {
            assert_eq!(url, FEED);
            checks += 1;
            sink.write_all(feed.as_bytes()).map_err(|e| e.to_string())
        }, Some(&downloads)).unwrap();
        assert!(!downloads.join(duplicate).exists());
        checks += 1;
        assert_eq!(fs::read(downloads.join(first)).unwrap(), b"other payload");
        checks += 1;
        assert!(!next.exists() && !directory.join("ready.json").exists());
        checks += 1;
        assert!(!directory.join("download.part").exists() && user_file.is_file());
        checks += 1;
        installed.clean().unwrap();
    }
    let absent = root.join("missing-local-evidence");
    assert!(rea_owned::files(&absent).unwrap_err().contains(absent.to_str().unwrap()));
    checks += 1;
    let mut state = obj(vec![]);
    assert!(rea_investigation::prepare(&mut state, "What time is it?").unwrap().is_none());
    checks += 1;
    fs::remove_dir_all(root).unwrap();
    println!("Android, Windows and Linux cache cleanup, local walk diagnostic, and ordinary request verified");
    check_report::publish_count("update_cleanup", checks);
}
