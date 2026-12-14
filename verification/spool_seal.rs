//! Spool publish must fail when the directory or the spool file is a symlink.
#[path = "../core/spool_seal.rs"]
mod spool_seal;

use std::fs;
use std::path::PathBuf;

fn main() {
    write_spool_refuses_symlinked_spool_target_outside_system_temp();
    write_spool_refuses_symlinked_spool_dir();
    ordinary_spool_write_and_reload_still_work();
    println!("3 spool_seal checks passed");
}

fn write_spool_refuses_symlinked_spool_target_outside_system_temp() {
    let scratch = Scratch::new("target");
    let spool = scratch.path.join("spool");
    fs::create_dir(&spool).unwrap();
    let outside = scratch.path.join("outside-system-temp");
    assert!(
        !outside.starts_with(std::env::temp_dir()),
        "victim {} is inside the system temp",
        outside.display()
    );
    std::os::unix::fs::symlink(&outside, spool.join("ticket")).unwrap();
    let err = spool_seal::write_spool(&spool, "ticket", b"should-not-follow-target", || Ok(()));
    assert!(err.is_err(), "{err:?}");
    assert!(!outside.exists(), "spool write created {}", outside.display());
    assert!(fs::read(&outside).unwrap_or_default().is_empty());
}

fn write_spool_refuses_symlinked_spool_dir() {
    let scratch = Scratch::new("dir");
    let outside = scratch.path.join("outside-dir");
    fs::create_dir(&outside).unwrap();
    assert!(!outside.starts_with(std::env::temp_dir()));
    let linked = scratch.path.join("linked-spool");
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    let err = spool_seal::write_spool(&linked, "ticket", b"should-not-follow-dir", || Ok(()));
    assert!(err.is_err(), "{err:?}");
    assert!(fs::read_dir(&outside).unwrap().next().is_none(), "spool write entered {}", outside.display());

    let temp_target = std::env::temp_dir().join(format!("spool-seal-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_target);
    fs::create_dir(&temp_target).unwrap();
    let temp_link = scratch.path.join("temp-link");
    std::os::unix::fs::symlink(&temp_target, &temp_link).unwrap();
    let err = spool_seal::write_spool(&temp_link, "ticket", b"should-not-follow-temp", || Ok(()));
    assert!(err.is_err(), "{err:?}");
    assert!(fs::read_dir(&temp_target).unwrap().next().is_none());
    let _ = fs::remove_dir_all(&temp_target);
}

fn ordinary_spool_write_and_reload_still_work() {
    let scratch = Scratch::new("plain");
    let spool = scratch.path.join("spool");
    fs::create_dir(&spool).unwrap();
    assert!(!fs::symlink_metadata(&spool).unwrap().file_type().is_symlink());
    spool_seal::write_spool(&spool, "job", b"alpha-spool", || Ok(())).unwrap();
    assert_eq!(spool_seal::read_spool(&spool, "job", 64).unwrap(), b"alpha-spool");
    spool_seal::write_spool(&spool, "job", b"beta-spool", || Ok(())).unwrap();
    assert_eq!(spool_seal::read_spool(&spool, "job", 64).unwrap(), b"beta-spool");
    let meta = fs::symlink_metadata(spool.join("job")).unwrap();
    assert!(meta.file_type().is_file());
    assert!(!meta.file_type().is_symlink());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o077, 0, "{:o}", meta.permissions().mode());
    }
}

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let root = std::env::current_dir().unwrap_or_else(|error| panic!("cwd: {error}"));
        assert!(
            !root.starts_with(std::env::temp_dir()),
            "run this twin from a directory outside the system temp"
        );
        let path = root.join("output").join(format!("spool-seal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Scratch { path }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod named {
    #[test]
    fn write_spool_refuses_symlinked_spool_target_outside_system_temp() {
        super::write_spool_refuses_symlinked_spool_target_outside_system_temp();
    }

    #[test]
    fn write_spool_refuses_symlinked_spool_dir() {
        super::write_spool_refuses_symlinked_spool_dir();
    }

    #[test]
    fn ordinary_spool_write_and_reload_still_work() {
        super::ordinary_spool_write_and_reload_still_work();
    }
}
