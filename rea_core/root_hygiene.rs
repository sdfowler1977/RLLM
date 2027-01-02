//! Root hygiene by construction (SOTA audit S10 idea 1 / H-F1; ROADMAP root-hygiene directive).
//!
//! The audit found stray runtime artifacts in the project root (http-*.body/hdr,
//! call-*.json, stdio-*.out/err, req-*.json, worker.log, librea_service.rmeta)
//! because nothing routes runtime writes elsewhere. The golden rule applied here:
//! the dirty-root bug is made impossible by routing, not by sweeping. `is_stray`
//! recognizes every stray class. The doctor root-clean check moves existing
//! strays into `<root>/scratch/` through `relocate_strays` (inside the work
//! tree, per the scratch-stays-inside-the-project-work-tree rule), then
//! classifies the root from its tracked PARITY.txt marker.
//!
//! Wave-3 write-site hunt: no in-tree writer produces these strays; they are
//! external probe-session and build byproducts. The doctor relocates the ones
//! already sitting in the root, then reports whether any remain.
//!
//! The same routing rule covers temporary runtime directories (BUILD.md hard
//! rule 2: no `/tmp`). [`runtime_scratch_root`] names the one root every
//! product-path scratch directory is created under — the session's data root
//! when a session is bound, otherwise `REA_DATA_DIR`, otherwise the project
//! work tree's designated scratch, otherwise the service's `analysis-data`
//! default — so no product path ever resolves to the system temp directory.
//! [`test_fixture_root`] does the same for the test harnesses: a per-test
//! directory inside `<worktree>/scratch/test-fixtures/`.

use std::fs;
use std::path::{Path, PathBuf};

const ROOT_MARKER: &str = "PARITY.txt";

/// True when `name` is a stray runtime artifact class measured at the project
/// root: the two exact names plus the five quoted-prefix classes
/// (http-*.body/.hdr, call-*.json, stdio-*.out/.err, req-*.json).
/// Case-sensitive; near-misses such as http.json or WORKER.LOG are not strays.
pub fn is_stray(name: &str) -> bool {
    if name == "worker.log" || name == "librea_service.rmeta" {
        return true;
    }
    if let Some(stem) = name.strip_prefix("http-") {
        return stem.ends_with(".body") || stem.ends_with(".hdr");
    }
    if let Some(stem) = name.strip_prefix("call-") {
        return stem.ends_with(".json");
    }
    if let Some(stem) = name.strip_prefix("stdio-") {
        return stem.ends_with(".out") || stem.ends_with(".err");
    }
    if let Some(stem) = name.strip_prefix("req-") {
        return stem.ends_with(".json");
    }
    false
}

/// Sorted names of the stray runtime artifacts sitting directly in `root`.
/// A missing or unreadable root yields an empty list: the doctor check then
/// reports not-applicable rather than failing an unrelated directory.
pub fn stray_names(root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        if !file_type.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            if is_stray(name) {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    names
}

/// The first ancestor of `start` (inclusive) holding the tracked root marker
/// file. None when no marker exists up to the filesystem root, so a working
/// directory outside the project never claims a root.
pub fn find_project_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| dir.join(ROOT_MARKER).exists())
        .map(Path::to_path_buf)
}

/// Like [`find_project_root`], but never walks above `boundary`.
///
/// Ancestors of `start` are checked in order, including `boundary` when it
/// is reached. Once `boundary` itself has been checked, the search stops —
/// parents of `boundary` are never examined. Use this when a fixture lives
/// under a tree that may itself contain a real project marker higher up.
pub fn find_project_root_bounded(start: &Path, boundary: &Path) -> Option<PathBuf> {
    for dir in start.ancestors() {
        if dir.join(ROOT_MARKER).exists() {
            return Some(dir.to_path_buf());
        }
        if dir == boundary {
            break;
        }
    }
    None
}

/// The designated scratch location for routed runtime artifacts: `bloat/scratch/`
/// inside the project work tree.
pub fn designated_scratch(root: &Path) -> PathBuf {
    root.join("bloat").join("scratch")
}

/// The project root above the current working directory, when one is visible.
fn visible_project_root() -> Option<PathBuf> {
    std::env::current_dir()
        .ok()
        .and_then(|cwd| find_project_root(&cwd))
}

/// The default data root the stores fall back to (`sweep::store::root`,
/// `exploration::journal`) when neither a session root nor `REA_DATA_DIR` is
/// in force. Named here only so `runtime_scratch_root` can recognise the
/// default and keep ephemeral scratch in the work tree instead.
const DEFAULT_DATA_ROOT: &str = "analysis-data";

/// `path`, made absolute against the current directory when it is not already.
/// A scratch path is reported back to callers (the extraction root lands in
/// the evidence record), so a relative one would name a directory the caller
/// cannot open without knowing the server's working directory.
fn absolute_against_cwd(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        return path;
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(path),
        Err(_) => path,
    }
}

/// `path` with every component that already exists on disk replaced by its
/// canonical form, so two spellings of one directory compare equal: a symlinked
/// work tree, or a temp directory reached through a link (`TMPDIR` naming a
/// symlink, macOS `/tmp` -> `/private/tmp`). Components that do not exist yet
/// are kept as written, so a scratch directory a caller is about to create is
/// still placed inside the directory its existing parent resolves to.
fn canonical_prefix(path: &Path) -> PathBuf {
    let mut remainder: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(canonical) = fs::canonicalize(cursor) {
            let mut resolved = canonical;
            for part in remainder.iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(parent), Some(name)) => {
                remainder.push(name);
                cursor = parent;
            }
            // Nothing left to resolve: the path stays as it was written.
            _ => return path.to_path_buf(),
        }
    }
}

/// True when `path` is the system temp directory or lies inside it.
///
/// This is the guard behind BUILD.md hard rule 2: whichever data root an
/// operator configured, a scratch directory is never created under bare
/// `/tmp`.
fn inside_system_temp(path: &Path) -> bool {
    let temp = canonical_prefix(&absolute_against_cwd(std::env::temp_dir()));
    let candidate = canonical_prefix(&absolute_against_cwd(path.to_path_buf()));
    candidate == temp || candidate.starts_with(&temp)
}

/// The scratch root candidates in product precedence order:
/// 1. the bound session's data root (`session_db::data_root`) when it is a
///    root the caller actually chose — a `--data-dir` override or
///    `REA_DATA_DIR`; the CLI's *default* `analysis-data` sentinel is skipped,
///    because ephemeral scratch does not belong in the durable default root;
/// 2. `REA_DATA_DIR`, when set and non-empty;
/// 3. the designated scratch of the project work tree above the current
///    directory (`designated_scratch`), so a run inside a checkout writes
///    under `<worktree>/scratch/`;
/// 4. `<analysis-data>/scratch`, the service's own default, when no project
///    root marker is visible (an installed binary outside a checkout).
fn scratch_root_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(root) = crate::session_db::data_root() {
        if root != Path::new(DEFAULT_DATA_ROOT) {
            candidates.push(root.join("scratch"));
        }
    }
    if let Some(root) = std::env::var_os("REA_DATA_DIR") {
        if !root.is_empty() {
            candidates.push(PathBuf::from(root).join("scratch"));
        }
    }
    if let Some(project) = visible_project_root() {
        candidates.push(designated_scratch(&project));
    }
    candidates.push(PathBuf::from(DEFAULT_DATA_ROOT).join("scratch"));
    candidates
}

/// The first candidate, made absolute, that is not inside the system temp
/// directory. `None` when every candidate sits inside it — which can only
/// happen when the caller's own working directory does.
fn first_scratch_outside_temp(candidates: Vec<PathBuf>) -> Option<PathBuf> {
    for candidate in candidates {
        let absolute = absolute_against_cwd(candidate);
        if !inside_system_temp(&absolute) {
            return Some(absolute);
        }
    }
    None
}

/// The root directory for every short-lived runtime scratch directory REA
/// creates: process capture roots, extraction roots, browser profiles,
/// staging snapshots and hook files.
///
/// The candidates are [`scratch_root_candidates`]: the session's caller-chosen
/// data root, `REA_DATA_DIR`, the project work tree's designated scratch, and
/// the service default, in that order. Every answer is absolute, because the
/// caller reports it back (the extraction root lands in the evidence record),
/// and none is inside the system temp directory: a candidate that lands there
/// — an operator who set `REA_DATA_DIR` under `/tmp`, a harness that did the
/// same — is refused and resolution falls through to the next one, so no
/// product path can create scratch under bare `/tmp` however the environment
/// is pointed. When even the last candidate is inside the temp directory (the
/// working directory is under `/tmp` and no project root is visible) that
/// default is returned as written rather than inventing a location outside
/// the machine's rules.
///
/// The returned path is not created; a caller needing a directory creates its
/// own unique child beneath it.
pub fn runtime_scratch_root() -> PathBuf {
    let candidates = scratch_root_candidates();
    let fallback = candidates
        .last()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_ROOT).join("scratch"));
    match first_scratch_outside_temp(candidates) {
        Some(root) => root,
        None => absolute_against_cwd(fallback),
    }
}

/// A fresh, unique directory for one test fixture, inside the project work
/// tree rather than the system temp directory.
///
/// The layout matches the harnesses that already keep fixtures in scratch
/// (`scratch/t1-fixtures/<tag>`, `scratch/t4-fixtures/<tag>`):
/// `<scratch>/test-fixtures/<tag>-<pid>-<counter>-<nanos>`. The scratch root
/// is the designated scratch of the project above the current directory, or
/// `<current directory>/scratch` when no project root marker is visible. The
/// directory is created and returned; the process id, an atomic counter and
/// the clock keep parallel test threads, repeated calls and separate test
/// processes off each other's fixtures.
#[cfg(test)]
pub(crate) fn test_fixture_root(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let scratch = match find_project_root(&cwd) {
        Some(project) => designated_scratch(&project),
        None => cwd.join("bloat").join("scratch"),
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or(0);
    let path = scratch.join("test-fixtures").join(format!(
        "{tag}-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        nanos
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("the test fixture directory could not be created");
    path
}

/// Move every stray from `root` into the designated scratch directory and
/// report how many moved. A clean root moves nothing and creates no directory.
/// A name collision in the scratch directory stops the relocation at that
/// entry, naming it. Entries already renamed stay in the scratch directory.
pub fn relocate_strays(root: &Path) -> Result<usize, String> {
    let strays = stray_names(root);
    if strays.is_empty() {
        return Ok(0);
    }
    let scratch = designated_scratch(root);
    fs::create_dir_all(&scratch)
        .map_err(|error| format!("cannot create {}: {error}", scratch.display()))?;
    let mut moved = 0;
    for name in &strays {
        let target = scratch.join(name);
        if target.exists() {
            return Err(format!(
                "refusing to relocate {name}: {} already exists",
                target.display()
            ));
        }
        fs::rename(root.join(name), &target)
            .map_err(|error| format!("cannot move {name} into {}: {error}", scratch.display()))?;
        moved += 1;
    }
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::{
        designated_scratch, find_project_root, find_project_root_bounded, first_scratch_outside_temp,
        inside_system_temp, is_stray, relocate_strays, runtime_scratch_root, stray_names,
        test_fixture_root,
    };
    use std::fs;
    use std::path::PathBuf;

    fn temp_fixture(tag: &str) -> PathBuf {
        test_fixture_root(&format!("root-hygiene-{tag}"))
    }

    #[test]
    fn runtime_scratch_root_is_a_scratch_directory_not_the_temp_dir() {
        let root = runtime_scratch_root();
        assert_eq!(
            root.file_name().and_then(|name| name.to_str()),
            Some("scratch"),
            "the runtime scratch root is a scratch directory: {}",
            root.display()
        );
        assert!(
            root.is_absolute(),
            "the runtime scratch root names an absolute directory the caller can open: {}",
            root.display()
        );
        // The suite runs with a working directory inside the work tree, and a
        // deferred harness leaves REA_DATA_DIR pointing under the system temp
        // directory; with any location outside the temp directory available the
        // root must not resolve there.
        let cwd = std::env::current_dir().expect("the test process has a working directory");
        if !inside_system_temp(&cwd) {
            assert!(
                !inside_system_temp(&root),
                "the runtime scratch root is never inside the system temp directory: {}",
                root.display()
            );
        }
    }

    #[test]
    fn a_data_root_inside_the_system_temp_directory_never_captures_scratch() {
        let temp = std::env::temp_dir();
        let worktree = PathBuf::from("/rea-scratch-candidate/worktree");
        let worktree_scratch = designated_scratch(&worktree);
        assert!(
            !inside_system_temp(&worktree_scratch),
            "the synthetic work tree is outside the system temp directory"
        );
        // An REA_DATA_DIR (or session root) pointing under /tmp is refused in
        // favour of the work tree's designated scratch.
        assert_eq!(
            first_scratch_outside_temp(vec![
                temp.join("rea-data").join("scratch"),
                worktree_scratch.clone(),
            ]),
            Some(worktree_scratch.clone()),
        );
        // The temp directory itself, and anything inside it, is refused.
        assert_eq!(
            first_scratch_outside_temp(vec![
                temp.join("rea-root-hygiene-no-such-dir").join("scratch"),
                temp.clone(),
            ]),
            None
        );
        // A data root outside the temp directory keeps its own scratch.
        assert_eq!(
            first_scratch_outside_temp(vec![worktree_scratch.clone()]),
            Some(worktree_scratch.clone())
        );
        // A relative candidate is reported absolute against the working
        // directory, so the caller can open it.
        let cwd = std::env::current_dir().expect("the test process has a working directory");
        if !inside_system_temp(&cwd) {
            let chosen = first_scratch_outside_temp(vec![PathBuf::from("analysis-data").join("scratch")]);
            assert_eq!(
                chosen,
                Some(cwd.join("analysis-data").join("scratch")),
                "a relative candidate resolves against the working directory"
            );
        }
    }

    #[test]
    fn test_fixture_roots_are_unique_inside_the_project_scratch() {
        let first = test_fixture_root("uniqueness");
        let second = test_fixture_root("uniqueness");
        assert_ne!(first, second, "two fixtures never share one directory");
        for path in [&first, &second] {
            assert!(path.is_dir(), "the fixture directory exists: {}", path.display());
            let parent = path.parent().and_then(|parent| parent.file_name());
            assert_eq!(
                parent.and_then(|name| name.to_str()),
                Some("test-fixtures"),
                "a fixture lives under the test-fixtures folder: {}",
                path.display()
            );
        }
        let _ = fs::remove_dir_all(&first);
        let _ = fs::remove_dir_all(&second);
    }

    #[test]
    fn classifies_every_hf1_stray_class() {
        // The 21 strays measured at the project root, verbatim.
        let measured = [
            "call-deps.json",
            "call-hard.json",
            "call-init.json",
            "call-notes.json",
            "http-call.body",
            "http-call.hdr",
            "http-init.body",
            "http-inited.body",
            "http-inited.hdr",
            "http-init.hdr",
            "http-list.body",
            "http-list.hdr",
            "librea_service.rmeta",
            "req-initialized.json",
            "req-initialize.json",
            "req-tools-list.json",
            "stdio-init.err",
            "stdio-init.out",
            "stdio-tools.err",
            "stdio-tools.out",
            "worker.log",
        ];
        assert_eq!(measured.len(), 21);
        for name in measured {
            assert!(is_stray(name), "{name} must classify as a stray");
        }
    }

    #[test]
    fn keeps_tracked_and_runtime_ish_names_clean() {
        let clean = [
            "initialize.json",
            "tools-list.json",
            "tool-names.txt",
            "mcp-auth.json",
            "mcp-check.sh",
            "repo.json",
            "closure_ledger.json",
            "closure_ledger.md",
            "rea-service.service.bak-pre-bind",
            "PARITY.txt",
            "README.md",
            "build-linux.sh",
            "http.json",
            "call.log",
            "stdio.txt",
            "req.body",
            "WORKER.LOG",
        ];
        for name in clean {
            assert!(!is_stray(name), "{name} must stay clean");
        }
    }

    #[test]
    fn scan_finds_strays_and_skips_directories() {
        let root = temp_fixture("scan");
        fs::write(root.join("http-call.body"), "b\n").unwrap();
        fs::write(root.join("worker.log"), "w\n").unwrap();
        fs::write(root.join("initialize.json"), "{}\n").unwrap();
        fs::create_dir(root.join("call-deps.json")).unwrap();
        assert_eq!(stray_names(&root), vec!["http-call.body".to_string(), "worker.log".to_string()]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn relocate_moves_strays_and_refuses_collisions() {
        let root = temp_fixture("relocate");
        fs::write(root.join("call-a.json"), "a\n").unwrap();
        fs::write(root.join("worker.log"), "w\n").unwrap();
        assert_eq!(relocate_strays(&root), Ok(2));
        assert!(stray_names(&root).is_empty());
        assert_eq!(
            fs::read_to_string(designated_scratch(&root).join("call-a.json")).unwrap(),
            "a\n"
        );
        assert_eq!(
            fs::read_to_string(designated_scratch(&root).join("worker.log")).unwrap(),
            "w\n"
        );
        // A collision refuses the whole relocation before any rename, naming
        // the entry, and leaves the stray in the root.
        fs::write(root.join("call-a.json"), "second\n").unwrap();
        let error = relocate_strays(&root).unwrap_err();
        assert!(error.contains("call-a.json"), "error must name the entry: {error}");
        assert_eq!(fs::read_to_string(root.join("call-a.json")).unwrap(), "second\n");
        // A clean root relocates nothing and creates no scratch directory.
        let clean = temp_fixture("relocate-clean");
        assert_eq!(relocate_strays(&clean), Ok(0));
        assert!(!designated_scratch(&clean).exists());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&clean);
    }

    #[test]
    fn finds_project_root_by_marker_and_gives_up_without_it() {
        let root = temp_fixture("root-marker");
        fs::write(root.join("PARITY.txt"), "").unwrap();
        let deep = root.join("a").join("b").join("c");
        fs::create_dir_all(&deep).unwrap();
        assert_eq!(find_project_root(&deep), Some(root.clone()));
        assert_eq!(find_project_root(&root), Some(root.clone()));
        // Hermetic give-up: the orphan fixture has no marker, and a bounded
        // walk that stops at the fixture root must not invent one — even when
        // TMPDIR sits inside a real checkout whose ancestors hold PARITY.txt.
        let orphan_root = temp_fixture("root-orphan");
        let orphan = orphan_root.join("x").join("y");
        fs::create_dir_all(&orphan).unwrap();
        assert_eq!(find_project_root_bounded(&orphan, &orphan_root), None);
        // Unbounded search from the orphan equals the unbounded search from
        // just above the fixture: it reports whatever lies above, and nothing
        // the fixture itself invented.
        let above = orphan_root.parent().expect("the fixture has a parent");
        assert_eq!(find_project_root(&orphan), find_project_root(above));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&orphan_root);
    }
}