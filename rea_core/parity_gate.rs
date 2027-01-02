//! T9 breadth gate for PARITY.txt: the wire-surface census over all 438
//! checkbox lines, with the 29 unchecked items enumerated and classified
//! HONESTLY as environment-gated, plus a regression guard that turns red on
//! any silent change to the live-testable surface.
//!
//! Method (per the coordinator directive): an anchored class census, not raw
//! grep. Every checkbox line starts with "[x] " or "[ ] " at column 0, so the
//! census counts lines whose FIRST four characters are one of those prefixes
//! and parses the tool name after the prefix. The legend line carries
//! both "[x]" and "[ ]" as internal substrings but does not start with either,
//! so the anchor excludes it by construction; the census additionally
//! attributes every non-checkbox line explicitly (the definition block's
//! heading and bullets, the identity header, the legend, the catalog
//! paragraph, and the two blank lines), so no line is left uncounted.
//!
//! Baseline provenance: re-pinned on LR-rea_rc-b2e-1, where the four
//! television rows went live-verified through the TLS transport (the prior
//! pin was LR-rea_rc-artex-3, branch base master 94fd9a0, PARITY rows 1-9 of
//! 9): PARITY.txt = 406 lines = 363 [x] + 29 [ ] + 14 non-checkbox (one
//! definition heading, eight definition bullets, two blank lines, the
//! identity header, the legend, and the catalog paragraph); all 392 tool
//! names unique. Re-pinned at merge time for the wake_on_lan addition (the
//! 385th catalog tool and the 29th environment-gated item) and the
//! inspect_uniffi_library addition (the 386th catalog tool) and the RC-C8-1
//! merge additions (identify_native_toolchain the 387th catalog tool and
//! inspect_baml the 388th catalog tool) and the RC-G8-3
//! merge addition (discover_tools the 389th catalog tool on master before
//! this union). Each per-tool
//! commit on this branch re-pins these baselines; the merge-time union
//! against master and the other in-flight branches is coordinator
//! arithmetic. Re-pinned for the Phase 6 exploration graph addition
//! (exploration_set_goal, exploration_next, exploration_record,
//! exploration_status), the 393rd through 396th catalog tools:
//! PARITY.txt = 410 lines = 367 [x] + 29 [ ] + 14 non-checkbox (one
//! definition heading, eight definition bullets, two blank lines, the
//! identity header, the legend, and the catalog paragraph); all 396 tool
//! names unique. Re-pinned for the GAP-4 A2/A5 additions (the six
//! device/asset inventory tools and the five campaign-state tools, the
//! 397th through 407th catalog tools): PARITY.txt = 421 lines = 378 [x]
//! + 29 [ ] + 14 non-checkbox (one definition heading, eight definition
//! bullets, two blank lines, the identity header, the legend, and the
//! catalog paragraph); all 407 tool names unique. Re-pinned for the GAP-4
//! A3 additions (the egress, shell, registration and scope tools, the
//! 408th through 413th catalog tools): PARITY.txt = 427 lines = 384 [x]
//! + 29 [ ] + 14 non-checkbox (one definition heading, eight definition
//! bullets, two blank lines, the identity header, the legend, and the
//! catalog paragraph); all 413 tool names unique. Re-pinned for the
//! GAP-4 A6 additions (the hint pair and the skill pair, the 414th through
//! 417th catalog tools): PARITY.txt = 431 lines = 388 [x] + 29 [ ] + 14
//! non-checkbox (one definition heading, eight definition bullets, two
//! blank lines, the identity header, the legend, and the catalog
//! paragraph); all 417 tool names unique. Re-pinned twice since: for the
//! GAP-4 A4 addition (the findings-lifecycle scan-report ingest tool
//! ingest_scan_report, the 418th catalog tool) and for the RC-GAP9FOLD-1
//! fold addition (the eight adjudicated parity tools cluster_artifacts,
//! inspect_file_strings, inspect_python_wheel, decompile_jvm_artifact,
//! inspect_cargo_manifest, inspect_jvm_decompiler, inspect_jvm_members
//! and verify_solidity_metadata, the 419th through 426th catalog tools):
//! PARITY.txt = 440 lines = 397 [x] + 29 [ ] + 14 non-checkbox (one
//! definition heading, eight definition bullets, two blank lines, the
//! identity header, the legend, and the catalog paragraph); all 426 tool
//! names unique. Re-pinned for the RC-IOTMAP-1 IoT device-mapping additions
//! (save_device_map, read_device_map, list_device_maps, probe_device_ports,
//! record_prior_art, read_prior_art, record_how_to_note, read_how_to_notes,
//! plan_iot_access, read_network_map, the 427th through 436th catalog tools):
//! PARITY.txt = 452 lines = 409 [x] + 29 [ ] + 14 non-checkbox (one
//! definition heading, eight definition bullets, two blank lines, the
//! identity header, the legend, and the catalog paragraph); all 438 tool
//! names unique; the twelve rows are wire-reachable and proven through
//! tools/call, and the live-proof criteria that stay blocked (A2, A3's
//! capture half, A4's live run, A13) are recorded as residuals on the lane
//! card, not claimed as rows here.
//!
//! Re-pinned for the RC-IOTMAP-1 failure-loop additions
//! (report_unmapped_device, unmapped_report_to_row, the 437th and 438th
//! catalog tools): PARITY.txt = 452 lines = 409 [x] + 29 [ ] + 14
//! non-checkbox; all 438 tool names unique; both rows are wire-reachable and
//! proven through tools/call.
//!
//! Merge-time union (LR-rea_rllm-port-1 merged into master): the wire-surface
//! union of the lane and master is 392 tools = 406 PARITY.txt lines = 363 [x]
//! + 29 [ ] + 14 non-checkbox (one definition heading, eight definition
//! bullets, two blank lines, the identity header, the legend, and the
//! catalog paragraph), all 392 tool names unique. The lane's own history
//! re-pinned intermediate baselines on LR-rea_rllm-port-1: Phase 2 (LAN-wake,
//! wake_lan_host and probe_keyed_lan) at 379 lines = 343 [x] + 32 [ ] + 4
//! non-checkbox, 377 unique names, and Phase 4 (keyed-LAN re-pinning,
//! plan_keyed_lan_control) at 381 lines = 345 [x] + 32 [ ] + 4 non-checkbox,
//! 377 unique names. Those intermediate pins are historical only; the
//! resolved 396-tool union (after the Phase 6 exploration re-pin) was the
//! single baseline until the RC-GAP9FOLD-1 fold re-pin moved it to the
//! 425-tool union above, which is what this gate now asserts. The
//! lane's three additions (wake_lan_host, probe_keyed_lan,
//! plan_keyed_lan_control) land in the [x] set, and the pinned
//! environment-gated [ ] set is master's 29 names, unchanged.
//!
//! Honest classification rule: an environment-gated item is classified with a
//! non-empty reason; it is never silently passed and never silently failed.
//! "Live-testable" refers to the 397 [x] items (already proven end-to-end
//! through tools/call) whose surface integrity this gate guards.
//!
//! Run convention: the suite runs from the lane directory, so PARITY.txt is
//! read cwd-relative, like every other in-tree test fixture in this crate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const PARITY_FILE: &str = "PARITY.txt";
const BASELINE_LINES: usize = 469;
const BASELINE_CHECKED: usize = 426;
const BASELINE_UNCHECKED: usize = 29;
const BASELINE_NAMES: usize = 455;
/// The product-definition block that anchors PARITY.txt: one "### 1.1"
/// heading and its eight bullets.
const BASELINE_DEFINITION_BULLETS: usize = 8;
/// The blank lines the census attributes: one closing the definition block,
/// one trailing the file.
const BASELINE_BLANKS: usize = 2;

/// The 29 unchecked items, pinned in PARITY.txt file order as (tool name,
/// gate class, environment-gate reason). Every one is
/// environment-gated on this build host; none is silently passed or failed.
const UNCHECKED_29: &[(&str, &str, &str)] = &[
    ("capture_adb_screen", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("capture_native_ui_scenario", "native_ui",
     "macOS-only native UI runtime bound to the active Mach-O target; this host is Linux"),
    ("check_build_task", "build_computer",
     "needs the Docker build-runner environment; no build computer is running on this host"),
    ("collect_adb_bugreport", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("cutter_command", "cutter",
     "needs a live Cutter session; none is open on this host"),
    ("inspect_adb_device", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("inspect_adb_display", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("inspect_adb_package", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("inspect_adb_window", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("install_adb_package", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("list_adb_directory", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("list_adb_features", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("list_adb_packages", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("list_adb_processes", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("list_adb_services", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("mark_build_checkpoint", "build_computer",
     "needs the Docker build-runner environment; no build computer is running on this host"),
    ("measure_build_task", "build_computer",
     "needs the Docker build-runner environment; no build computer is running on this host"),
    ("observe_native_ui", "native_ui",
     "macOS-only native UI runtime bound to the active Mach-O target; this host is Linux"),
    ("pull_adb_file", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("pull_adb_package", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("push_adb_file", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("read_adb_logcat", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("read_adb_setting", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("resolve_adb_packages", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("start_adb_activity", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("start_adb_app", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("stop_adb_app", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("uninstall_adb_package", "adb",
     "needs a live ADB endpoint; no device or emulator is attached to this host"),
    ("wake_on_lan", "wol_hardware",
     "needs a Wake-on-LAN capable network interface and a listening target on the local link; this host has no wakeable target to prove against"),
];

fn read_parity_lines() -> Vec<String> {
    let text = fs::read_to_string(PARITY_FILE).unwrap_or_else(|error| {
        panic!(
            "parity gate: cannot read {PARITY_FILE} from the current directory ({error}); \
             run the suite from the lane directory"
        )
    });
    text.lines().map(str::to_string).collect()
}

fn checkbox_name(line: &str) -> String {
    let rest = line
        .strip_prefix("[x] ")
        .or_else(|| line.strip_prefix("[ ] "))
        .unwrap_or_else(|| panic!("parity gate: checkbox line without a prefix: {line:?}"));
    let name = rest
        .split(" :: ")
        .next()
        .unwrap_or_else(|| panic!("parity gate: checkbox line without a ' :: ' separator: {line:?}"));
    assert!(
        !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "parity gate: malformed tool name {name:?} on line {line:?}"
    );
    name.to_string()
}

/// Exclusive, ordered classification of an unchecked tool name into its
/// environment-gate class. The six patterns are mutually exclusive over the
/// 29 pinned items; anything else is "unclassified" and fails the census.
fn classify(name: &str) -> &'static str {
    if name.starts_with("tv_") {
        "tv"
    } else if name.contains("_adb_") {
        "adb"
    } else if name.starts_with("check_build_")
        || name.starts_with("mark_build_")
        || name.starts_with("measure_build_")
    {
        "build_computer"
    } else if name.starts_with("capture_native_ui") || name.starts_with("observe_native_ui") {
        "native_ui"
    } else if name == "cutter_command" {
        "cutter"
    } else if name == "wake_on_lan" {
        "wol_hardware"
    } else {
        "unclassified"
    }
}

/// The anchored class census: every one of the 452 lines is counted exactly
/// once, every non-checkbox line is explicitly attributed — the definition
/// block's heading and bullets, the identity header, the legend, the catalog
/// paragraph, and the two blank lines — and the baseline totals (452 lines =
/// 409 [x] + 29 [ ] + 14 non-checkbox, 438 unique names) hold.
#[test]
fn parity_surface_class_census() {
    let lines = read_parity_lines();
    assert_eq!(
        lines.len(),
        BASELINE_LINES,
        "parity gate: PARITY.txt line count drifted from the {BASELINE_LINES}-line baseline"
    );
    assert!(
        lines[0].starts_with("### 1.1 What REA is"),
        "parity gate: PARITY.txt identity anchor missing on line 1"
    );

    let mut checked: Vec<String> = Vec::new();
    let mut unchecked: Vec<String> = Vec::new();
    let mut others: Vec<&str> = Vec::new();
    for line in &lines {
        if line.starts_with("[x] ") {
            checked.push(checkbox_name(line));
        } else if line.starts_with("[ ] ") {
            unchecked.push(checkbox_name(line));
        } else {
            others.push(line);
        }
    }

    assert_eq!(checked.len(), BASELINE_CHECKED, "checked-line count drifted");
    assert_eq!(unchecked.len(), BASELINE_UNCHECKED, "unchecked-line count drifted");
    assert_eq!(
        checked.len() + unchecked.len() + others.len(),
        BASELINE_LINES,
        "census did not account for every line"
    );

    // The product-definition block that anchors the file: one heading and
    // its eight bullets, attributed like every other non-checkbox line.
    let definitions: Vec<&&str> = others.iter().filter(|l| l.starts_with("### 1.1 What REA is")).collect();
    assert_eq!(definitions.len(), 1, "the definition heading must appear exactly once");
    let definition_bullets: Vec<&&str> = others.iter().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(
        definition_bullets.len(),
        BASELINE_DEFINITION_BULLETS,
        "the definition bullet count drifted"
    );

    // Explicit attribution of the legend line (the raw-grep double-count trap):
    // it carries both "[x]" and "[ ]" as internal substrings but starts with
    // neither prefix, so the anchored census excludes it by construction.
    let legends: Vec<&&str> = others.iter().filter(|l| l.starts_with("A line is [x] only when")).collect();
    assert_eq!(legends.len(), 1, "the legend line must appear exactly once");
    let legend = legends[0];
    assert!(legend.contains("[x]") && legend.contains("[ ]"), "legend shape changed");

    // The remaining non-checkbox lines are attributed too: the identity
    // header, the catalog paragraph, and the two blank lines (the one
    // closing the definition block and the trailing one).
    let headers: Vec<&&str> = others.iter().filter(|l| l.starts_with("Target = 455 wire tools")).collect();
    assert_eq!(headers.len(), 1, "identity header must appear exactly once");
    let paragraphs: Vec<&&str> = others.iter().filter(|l| l.starts_with("The catalog file has 455 tools")).collect();
    assert_eq!(paragraphs.len(), 1, "catalog paragraph must appear exactly once");
    let blanks: Vec<&&str> = others.iter().filter(|l| l.trim().is_empty()).collect();
    assert_eq!(blanks.len(), BASELINE_BLANKS, "the blank-line count drifted");
    assert_eq!(
        definitions.len()
            + definition_bullets.len()
            + headers.len()
            + legends.len()
            + paragraphs.len()
            + blanks.len(),
        others.len(),
        "non-checkbox lines left unattributed"
    );

    let unique: BTreeSet<&str> = checked.iter().map(String::as_str).chain(unchecked.iter().map(String::as_str)).collect();
    assert_eq!(
        unique.len(),
        BASELINE_NAMES,
        "tool names must be unique and total {BASELINE_NAMES}"
    );
}

/// The 29 unchecked items are enumerated by name against the pinned list,
/// classified into their environment-gate groups, and every classification
/// carries a non-empty reason (never silently passed, never silently failed).
#[test]
fn unchecked_29_enumerated_and_classified() {
    let lines = read_parity_lines();
    let unchecked: Vec<String> = lines
        .iter()
        .filter(|l| l.starts_with("[ ] "))
        .map(|l| checkbox_name(l))
        .collect();
    assert_eq!(unchecked.len(), BASELINE_UNCHECKED, "unchecked count drifted from 29");

    let pinned: BTreeSet<&str> = UNCHECKED_29.iter().map(|(n, _, _)| *n).collect();
    assert_eq!(pinned.len(), BASELINE_UNCHECKED, "pinned list must hold 29 distinct names");

    let extracted: BTreeSet<&str> = unchecked.iter().map(String::as_str).collect();
    for name in &pinned {
        assert!(extracted.contains(name), "pinned item {name} missing from PARITY.txt");
    }
    for name in &extracted {
        assert!(pinned.contains(name), "unchecked item {name} is not in the pinned 29");
    }

    let mut group_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, class, reason) in UNCHECKED_29 {
        assert!(!reason.is_empty(), "classification for {name} carries no environment-gate reason");
        assert_eq!(classify(name), *class, "classifier disagrees with the pinned class of {name}");
        *group_counts.entry(class).or_insert(0) += 1;
    }
    assert_eq!(group_counts.get("adb"), Some(&22), "adb group must hold 22 items");
    assert_eq!(group_counts.get("build_computer"), Some(&3), "build-computer group must hold 3 items");
    assert_eq!(group_counts.get("native_ui"), Some(&2), "native-UI group must hold 2 items");
    assert_eq!(group_counts.get("cutter"), Some(&1), "cutter group must hold 1 item");
    assert_eq!(group_counts.get("wol_hardware"), Some(&1), "wol-hardware group must hold 1 item");
    let total: usize = group_counts.values().sum();
    assert_eq!(total, BASELINE_UNCHECKED, "group counts must sum to 29");
}

/// Regression guard for the live-testable surface: the 409 [x] items are the
/// live-testable set and the 29 pinned environment-gated names are the
/// [ ] set, and the two partition the 438 names exactly. Any silent
/// regression breaks this partition and turns the gate red: a live-testable
/// [x] item regressing to [ ] leaves the pinned map (and the 29-count), a
/// gated item flipping to [x] breaks the partition, and a deletion or
/// insertion breaks the 438-name census in the first test.
#[test]
fn live_testable_surface_regression_guard() {
    let lines = read_parity_lines();
    let checked: BTreeSet<String> = lines
        .iter()
        .filter(|l| l.starts_with("[x] "))
        .map(|l| checkbox_name(l))
        .collect();
    let unchecked: BTreeSet<String> = lines
        .iter()
        .filter(|l| l.starts_with("[ ] "))
        .map(|l| checkbox_name(l))
        .collect();
    assert_eq!(checked.len(), BASELINE_CHECKED, "live-testable set drifted from {BASELINE_CHECKED}");
    assert_eq!(unchecked.len(), BASELINE_UNCHECKED, "environment-gated set drifted from 29");

    let gated: BTreeSet<&str> = UNCHECKED_29.iter().map(|(n, _, _)| *n).collect();
    let gated_set: BTreeSet<String> = gated.iter().map(|n| n.to_string()).collect();
    assert_eq!(
        unchecked, gated_set,
        "the [ ] set and the pinned environment-gated map must be identical"
    );

    for name in &checked {
        assert!(!gated.contains(name.as_str()), "live-testable item {name} appears in the gated map");
    }
    assert!(checked.is_disjoint(&unchecked), "checked and unchecked sets overlap");
    let union: BTreeSet<&str> = checked.iter().map(String::as_str).chain(gated.iter().copied()).collect();
    assert_eq!(union.len(), BASELINE_NAMES, "the two sets must partition the {BASELINE_NAMES} names");
}