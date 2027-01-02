//! Build-time stamp contract: the authoritative-state entry in the ledger.
//!
//! S-F2 ("build.md authoritative entry behind master") was killed at the
//! source by SOTA-AUDIT-v1.1.md S10 idea 3: build.md's top entry is
//! generated at build time (git SHA + date) so consumers never read a
//! stale-era entry. The runtime implementation is the build-linux.sh hook,
//! which refreshes the marker block on every successful build; this module
//! pins the contract that hook implements, so the contract is regression-
//! tested in this service's test suite.
//!
//! This module is cfg(test)-gated in core/service.rs: a --crate-type bin
//! product build excludes the module entirely, so the shipped surface is
//! unchanged. The Windows build path (build-service.ps1) carries no hook
//! yet; that is a recorded residual, not a silent omission.

const BEGIN_MARKER: &str = "<!-- build-stamp:begin -->";
const END_MARKER: &str = "<!-- build-stamp:end -->";
const ANCHOR_PREFIX: &str = "Authoritative state at";

/// Renders one authoritative-state entry line in the ledger's convention.
/// The text must stay byte-identical to the `entry` string the
/// build-linux.sh hook writes.
fn render_entry(sha: &str, ref_state: &str, timestamp: &str) -> String {
    format!(
        "Authoritative state at {timestamp}: `{sha}` ({ref_state}) — build-time generated authoritative entry; build-linux.sh refreshes this block on every successful build; this block, not the historical entries below, is the current authoritative state."
    )
}

/// Returns the git SHA of the ledger's first (topmost) authoritative-state
/// entry — the value consumers must read as the current authoritative
/// state. The SHA is the first backticked token on that line; a topmost
/// anchor line without one yields None rather than digging deeper.
fn top_authoritative_sha(content: &str) -> Option<&str> {
    for line in content.lines() {
        let Some(rest) = line.strip_prefix(ANCHOR_PREFIX) else {
            continue;
        };
        let open = rest.find('`')?;
        let after = &rest[open + 1..];
        let close = after.find('`')?;
        return Some(&after[..close]);
    }
    None
}

/// Refreshes the ledger content around one entry. When the build-stamp
/// markers exist, the block between them is replaced; otherwise the block
/// is inserted before the first existing "Authoritative state at" entry;
/// when no anchor exists at all, the block is appended at the end. Lines
/// outside the block are preserved byte-for-byte, and the original's
/// trailing-newline state is preserved.
fn refresh_ledger(existing: &str, entry: &str) -> String {
    let trailing_newline = existing.ends_with('\n');
    let lines: Vec<String> = if existing.is_empty() {
        Vec::new()
    } else {
        let mut v: Vec<String> = existing.split('\n').map(str::to_owned).collect();
        if trailing_newline {
            v.pop();
        }
        v
    };

    if let (Some(begin), Some(end)) = (
        lines.iter().position(|l| l == BEGIN_MARKER),
        lines.iter().position(|l| l == END_MARKER),
    ) {
        if begin < end {
            let mut next = lines[..begin].to_vec();
            next.push(BEGIN_MARKER.to_owned());
            next.push(entry.to_owned());
            next.push(END_MARKER.to_owned());
            next.extend_from_slice(&lines[end + 1..]);
            return join_ledger(&next, trailing_newline);
        }
    }

    if let Some(anchor) = lines.iter().position(|l| l.starts_with(ANCHOR_PREFIX)) {
        let mut next = lines[..anchor].to_vec();
        next.push(BEGIN_MARKER.to_owned());
        next.push(entry.to_owned());
        next.push(END_MARKER.to_owned());
        next.extend_from_slice(&lines[anchor..]);
        return join_ledger(&next, trailing_newline);
    }

    let mut next = lines;
    next.push(BEGIN_MARKER.to_owned());
    next.push(entry.to_owned());
    next.push(END_MARKER.to_owned());
    join_ledger(&next, trailing_newline)
}

fn join_ledger(lines: &[String], trailing_newline: bool) -> String {
    let mut out = lines.join("\n");
    if trailing_newline {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        render_entry, refresh_ledger, top_authoritative_sha, ANCHOR_PREFIX, BEGIN_MARKER,
        END_MARKER,
    };

    #[test]
    fn entry_matches_the_ledger_convention() {
        let sha = "6d4097d573097c35b57dddc3ef1d07106ccbd2a7";
        let entry = render_entry(sha, "detached HEAD", "2026-12-12T00:58:23Z");
        assert!(entry.starts_with("Authoritative state at 2026-12-12T00:58:23Z: "));
        assert!(entry.contains(&format!("`{sha}`")));
        assert!(entry.contains("(detached HEAD)"));
        assert!(!entry.contains('\n'), "the entry must stay a single line");
        let ledger = format!("header line\n{entry}\nolder entry\n");
        assert_eq!(top_authoritative_sha(&ledger), Some(sha));
    }

    #[test]
    fn first_refresh_inserts_before_the_first_anchor() {
        let stale =
            "Authoritative state at 2026-12-09T18:17Z: master `5dc391e` (the pre-wave-3 era)";
        let ledger = format!("# build ledger\n\n{stale}\n\nmore history\n");
        let entry = render_entry("deadbeefdeadbeef", "main", "2026-12-12T01:02:03Z");
        let refreshed = refresh_ledger(&ledger, &entry);
        let expected =
            format!("# build ledger\n\n{BEGIN_MARKER}\n{entry}\n{END_MARKER}\n{stale}\n\nmore history\n");
        assert_eq!(
            refreshed, expected,
            "the first refresh must insert the block before the first existing entry"
        );
        assert_eq!(refreshed.matches(BEGIN_MARKER).count(), 1);
        assert_eq!(refreshed.matches(END_MARKER).count(), 1);
    }

    #[test]
    fn second_refresh_replaces_idempotently() {
        let stale =
            "Authoritative state at 2026-12-09T18:17Z: master `5dc391e` (the pre-wave-3 era)";
        let ledger = format!("# build ledger\n\n{stale}\n\nmore history\n");
        let first = render_entry("aaaa1111aaaa1111", "main", "2026-12-12T00:00:00Z");
        let once = refresh_ledger(&ledger, &first);
        let second = render_entry("bbbb2222bbbb2222", "main", "2026-12-12T01:00:00Z");
        let twice = refresh_ledger(&once, &second);
        let expected =
            format!("# build ledger\n\n{BEGIN_MARKER}\n{second}\n{END_MARKER}\n{stale}\n\nmore history\n");
        assert_eq!(
            twice, expected,
            "the second refresh must replace the block, never duplicate it"
        );
        assert_eq!(twice.matches(BEGIN_MARKER).count(), 1);
        assert_eq!(twice.matches(END_MARKER).count(), 1);
        assert!(twice.contains(&second));
        assert!(!twice.contains(&first));
    }

    #[test]
    fn top_entry_freshness_equals_build_sha() {
        // A stale-era ledger: the topmost authoritative entry is from an
        // old build (the S-F2 shape).
        let ledger = "# build ledger\n\nAuthoritative state at 2026-12-09T18:17Z: master `5dc391e` (the old era)\n\n## earlier\n\nAuthoritative state at 2026-12-09T17:48Z: master `47dc761` (older still)\n";
        let current_sha = "6d4097d573097c35b57dddc3ef1d07106ccbd2a7";
        let entry = render_entry(current_sha, "detached HEAD", "2026-12-12T00:58:23Z");
        let refreshed = refresh_ledger(ledger, &entry);
        // TASKLIST T10 acceptance: "Entry freshness matches build SHA/date;
        // stale-era claim impossible" — the topmost entry now carries this
        // build's SHA, and the stale-era entries remain as history below.
        assert_eq!(top_authoritative_sha(&refreshed), Some(current_sha));
        let top = refreshed
            .lines()
            .find(|l| l.starts_with(ANCHOR_PREFIX))
            .expect("a refreshed ledger always carries an authoritative entry");
        assert_eq!(top, entry);
        assert!(refreshed.contains("Authoritative state at 2026-12-09T18:17Z: master `5dc391e`"));
        assert!(refreshed.contains("Authoritative state at 2026-12-09T17:48Z: master `47dc761`"));
    }

    #[test]
    fn refresh_without_an_anchor_appends_the_block() {
        let ledger = "# build ledger\n\nno authoritative entry here yet\n";
        let entry = render_entry("c0ffee00c0ffee00", "main", "2026-12-12T02:00:00Z");
        let refreshed = refresh_ledger(ledger, &entry);
        let expected =
            format!("# build ledger\n\nno authoritative entry here yet\n{BEGIN_MARKER}\n{entry}\n{END_MARKER}\n");
        assert_eq!(refreshed, expected);
        assert_eq!(top_authoritative_sha(&refreshed), Some("c0ffee00c0ffee00"));
    }
}