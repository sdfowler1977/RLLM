//! The A8 lease pair over the store's lease journal (GAPS §6 items 23-24;
//! ARTEX lease_status / wait_for_lease): lease_status reports who holds a
//! target, its scope and its expiry; lease_wait blocks — bounded and
//! cancellable — until the named lease frees, then returns the grant.
//!
//! The lease journal is the store's own chain (journal.rs: append-only,
//! SHA-256 digest per row, seed "exploration-lease-journal"), keyed by
//! target alone — a lease needs no campaign object (GAPS §6: A8 lands
//! early as a standalone). The fold here re-derives every digest and prev
//! link exactly as object::load does for the object journals, so a chain
//! that was rewritten by hand, truncated or spliced reports the break
//! instead of hiding it, and rows past the break are not presented as if
//! they could be linked.
//!
//! Expiry is the release that needs no row: the journal is append-only, so
//! an occupying lease whose term has lapsed (now_ms >= expires_ms) reads as
//! free. The cancellation channel of lease_wait is the durable flag file
//! (journal.rs: the writer drops it, the blocked waiter observes it at its
//! next wake and consumes it, so one cancel serves one wait); the wake
//! channel is the store's lease wait queue (the build_computer precedent:
//! a waiter polls on a bounded condvar timeout, it never parks unbounded).

use super::journal::{self, Scan};
use super::object::{next_offset, number_field, optional_text, page_params, required_str};
use crate::Json;
use crate::Json::{Arr, Bool, Null};
use crate::plist::{self, n_i64, n_u64, obj, s};
use crate::Result;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// The typed model.
// ---------------------------------------------------------------------------

/// One lease row of the folded lease journal. The digest is the stored
/// row's own digest, recomputed from its bytes by the fold: it is what
/// identifies the grant a lease_wait appended.
#[derive(Clone)]
pub(super) struct LeaseRecord {
    pub holder: String,
    pub scope: Option<String>,
    pub status: String,
    pub acquired_ms: i64,
    pub expires_ms: i64,
    pub seq: u64,
    pub digest: String,
}

/// One target's typed lease view: the lease journal's chain state plus
/// the target's own chain-valid rows, in file order. `present` is false
/// when the target carries no chain-valid row — an absent target reads as
/// absent, never as an error.
pub(super) struct LeaseView {
    pub target: String,
    pub present: bool,
    pub history: Vec<LeaseRecord>,
    pub row_count: usize,
    pub head: Option<String>,
    pub corrupt_line: Option<usize>,
    pub torn_tail: bool,
    pub chain_broken_at: Option<u64>,
}

impl LeaseView {
    /// The last chain-valid row for the target: the current lease state.
    fn current(&self) -> Option<&LeaseRecord> {
        self.history.last()
    }

    /// Whether the target reads as free: no chain-valid row, a terminal
    /// row (completed, failed or cancelled), or an occupying row whose
    /// term has lapsed. Expiry is the release that needs no row (see the
    /// module header).
    fn free(&self) -> bool {
        match self.current() {
            None => true,
            Some(record) => journal::lease_terminal(&record.status) || journal::now_ms() >= record.expires_ms,
        }
    }

    /// The chain-state block, the same shape every tool in the family
    /// reports, so no tool presents a folded model without naming the
    /// condition of the chain it came from.
    fn chain_view(&self) -> Json {
        obj(vec![
            ("rows", n_u64(self.row_count as u64)),
            ("head", match &self.head {
                Some(digest) => s(digest),
                None => Null,
            }),
            ("corrupt_line", match self.corrupt_line {
                Some(position) => n_u64(position as u64),
                None => Null,
            }),
            ("torn_tail", Bool(self.torn_tail)),
            ("chain_broken_at", match self.chain_broken_at {
                Some(seq) => n_u64(seq),
                None => Null,
            }),
        ])
    }

    /// The current-state block: the folded last row with the derived
    /// readings. `expired` when an occupying term has lapsed, `active`
    /// when it has not. A target with no chain-valid row reads as current
    /// none.
    fn current_view(&self) -> Json {
        match self.current() {
            None => Null,
            Some(record) => {
                let occupies = journal::lease_occupies(&record.status);
                let expired = occupies && journal::now_ms() >= record.expires_ms;
                obj(vec![
                    ("holder", s(&record.holder)),
                    ("scope", match &record.scope {
                        Some(scope) => s(scope),
                        None => Null,
                    }),
                    ("status", s(&record.status)),
                    ("acquired_ms", n_i64(record.acquired_ms)),
                    ("expires_ms", n_i64(record.expires_ms)),
                    ("expired", Bool(expired)),
                    ("active", Bool(occupies && !expired)),
                ])
            }
        }
    }
}

/// Fold the lease journal for one target. The fold re-derives every
/// digest and prev link from the stored bytes; the first row that cannot
/// be re-derived breaks the chain and stops the fold. A missing journal
/// reads as an absent target; a corrupt line is reported, never hidden;
/// rows past a break are not presented as if they could be linked.
pub(super) fn load(target: &str) -> Result<LeaseView> {
    journal::validate_key("lease target", target)?;
    let path = journal::lease_journal_path();
    let scan: Scan = journal::scan_journal(&path)?;
    let seed = journal::chain_seed("exploration-lease-journal", "leases");
    let mut view = LeaseView {
        target: target.to_owned(),
        present: false,
        history: Vec::new(),
        row_count: 0,
        head: None,
        corrupt_line: scan.corrupt_line,
        torn_tail: scan.torn_tail,
        chain_broken_at: None,
    };
    let mut expected_prev = seed;
    for row in &scan.rows {
        let seq = number_field(row, "seq")? as u64;
        // The digest must recompute from the stored bytes, and the prev
        // link must reach the row before it (the seed for the first).
        let stored_digest = journal::field_text(row, "digest")?;
        let recomputed = journal::row_content_digest(row)?;
        if stored_digest != recomputed || journal::field_text(row, "prev")? != expected_prev {
            view.chain_broken_at = Some(seq);
            break;
        }
        expected_prev = stored_digest.clone();
        view.head = Some(stored_digest.clone());
        view.row_count += 1;
        plist::check_deadline()?;
        let body = row.get("body").map_err(|_| "a journal row carries no body".to_owned())?;
        // The lease journal owns leases: every row of a lease chain is a
        // lease row, and a foreign row cannot pass as one.
        let op = journal::field_text(row, "op")?;
        if op != "lease" {
            return Err(format!(
                "the lease journal carries a {op} row at sequence {seq}; it is not a lease chain"
            ));
        }
        let row_target = journal::field_text(body, "target")?;
        let holder = journal::field_text(body, "holder")?;
        let scope = optional_text(body, "scope")?;
        let raw_status = journal::field_text(body, "status")?;
        let status = journal::migrate_persisted_lease_status(&raw_status)?;
        let acquired_ms = number_field(body, "acquired_ms")?;
        let expires_ms = number_field(body, "expires_ms")?;
        if row_target == target {
            view.present = true;
            view.history.push(LeaseRecord {
                holder,
                scope,
                status,
                acquired_ms,
                expires_ms,
                seq,
                digest: stored_digest,
            });
        }
    }
    Ok(view)
}

// ---------------------------------------------------------------------------
// The tools. One per obligation; the names are the TOOLS const of the lane.
// ---------------------------------------------------------------------------

/// One folded record in the history page: the row as stored, with its
/// sequence in the chain.
fn record_json(record: &LeaseRecord) -> Json {
    obj(vec![
        ("holder", s(&record.holder)),
        ("scope", match &record.scope {
            Some(scope) => s(scope),
            None => Null,
        }),
        ("status", s(&record.status)),
        ("acquired_ms", n_i64(record.acquired_ms)),
        ("expires_ms", n_i64(record.expires_ms)),
        ("seq", n_u64(record.seq)),
    ])
}

/// lease_status (GAPS §6 item 23; ARTEX lease_status): report the lease
/// holders, scopes and expiry for one lease target — the current folded
/// state (holder, scope, status, acquisition and expiry timestamps, and
/// the derived expired and active readings), the bounded lease history
/// for the target, and the lease journal chain state. An occupying lease
/// whose term has lapsed reads as expired and inactive; a target with no
/// chain-valid rows reads as absent, never as an error.
pub(super) fn status(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let target = required_str(args, "target")?;
    let (offset, limit) = page_params(args)?;
    let view = load(&target)?;
    let total = view.history.len();
    let rows: Vec<Json> = view
        .history
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(record_json)
        .collect();
    Ok(obj(vec![
        ("target", s(&view.target)),
        ("present", Bool(view.present)),
        ("current", view.current_view()),
        ("rows_total", n_u64(total as u64)),
        ("offset", n_u64(offset as u64)),
        ("limit", n_u64(limit as u64)),
        ("next_offset", match next_offset(offset, limit, total) {
            Some(next) => n_u64(next as u64),
            None => Null,
        }),
        ("rows", Arr(rows)),
        ("chain", view.chain_view()),
    ]))
}

/// The named reasons of a wait that ended without a grant.
const REASON_CANCELLED: &str = "cancelled";
const REASON_BUDGET_EXHAUSTED: &str = "wait_budget_exhausted";

/// The report every lease_wait return carries: the requested holder and
/// scope, the grant (or its absence) with the named reason, the wait that
/// was spent, and the chain state at the moment of the return. The grant
/// is the row read back from the chain by its appended digest, never a
/// restatement of the append's own values — the fold is the authority.
fn wait_report(
    target: &str,
    holder: &str,
    scope: &Option<String>,
    grant: Option<&LeaseRecord>,
    reason: Option<&str>,
    ttl_ms: i64,
    waited_ms: i64,
    view: &LeaseView,
) -> Json {
    obj(vec![
        ("target", s(target)),
        ("holder", s(holder)),
        ("scope", match scope {
            Some(scope) => s(scope),
            None => Null,
        }),
        ("granted", Bool(grant.is_some())),
        ("reason", match reason {
            Some(reason) => s(reason),
            None => Null,
        }),
        ("ttl_ms", n_i64(ttl_ms)),
        ("waited_ms", n_i64(waited_ms)),
        ("grant", match grant {
            Some(record) => obj(vec![
                ("holder", s(&record.holder)),
                ("scope", match &record.scope {
                    Some(scope) => s(scope),
                    None => Null,
                }),
                ("status", s(&record.status)),
                ("acquired_ms", n_i64(record.acquired_ms)),
                ("expires_ms", n_i64(record.expires_ms)),
            ]),
            None => Null,
        }),
        ("current", view.current_view()),
        ("chain", view.chain_view()),
    ])
}

/// lease_wait. The synchronous wrapper over the exploration task store:
/// the grant loop below runs as that store's workload, the store records
/// the report, and this returns the recorded report.
pub(super) fn wait(args: &Json) -> Result<Json> {
    super::tasks::lease_wait_sync(args)
}

/// lease_wait (GAPS §6 item 24; ARTEX wait_for_lease): block — bounded
/// and cancellable — until the named lease frees, then return the grant.
/// The target reads as free when it carries no chain-valid row, its last
/// row is terminal, or its occupying term has lapsed; the wait obtains the
/// lease by appending the working row and reading it back from the chain
/// by its digest.
///
/// The cancellation channel is the target's durable flag file: the writer
/// drops it, the blocked waiter observes it at its next wake and consumes
/// it, so one cancel serves one wait; a cancel outranks a grant. The wake
/// channel is the store's lease wait queue (the build_computer precedent):
/// a same-process lease append wakes the waiter at once, anything else
/// arrives at the CANCEL_POLL_MS poll, and the wait_ms budget bounds the
/// wait — a waiter never parks unbounded.
///
/// The journal arbitrates: the fold-then-append is not atomic across
/// concurrent waiters, so two waiters woken by the same release both
/// append grants and the fold's last row wins. A grant is the record of
/// what this call appended, never a promise of exclusivity; the current
/// state and chain blocks of the report name where the chain stands.
pub(super) fn wait_for_grant(args: &Json) -> Result<Json> {
    let _deadline = plist::begin_deadline(args)?;
    let target = required_str(args, "target")?;
    let flag = journal::cancel_flag_path(&target)?;
    let holder = required_str(args, "holder")?;
    journal::validate_text("lease holder", &holder)?;
    let scope = match plist::opt_str(args, "scope")? {
        Some(text) if !text.is_empty() => {
            journal::validate_text("lease scope", text)?;
            Some(text.to_owned())
        }
        _ => None,
    };
    let ttl_ms =
        plist::opt_i64(args, "ttl_ms", journal::DEFAULT_LEASE_TTL_MS, 1, journal::MAX_LEASE_TTL_MS)?;
    let wait_ms =
        plist::opt_i64(args, "wait_ms", journal::DEFAULT_WAIT_MS, 1, journal::MAX_WAIT_MS)?;

    let started = Instant::now();
    let budget = Duration::from_millis(wait_ms as u64);
    let queue = journal::lease_wait_queue();
    loop {
        plist::check_deadline()?;

        // The durable cancellation flag: the writer drops it, this waiter
        // observes it at its next wake and consumes it. A cancel outranks
        // a grant: the waiter was told to stop, so it stops.
        if flag.is_file() {
            std::fs::remove_file(&flag)
                .map_err(|error| format!("the cancel flag could not be consumed: {error}"))?;
            let view = load(&target)?;
            return Ok(wait_report(
                &target,
                &holder,
                &scope,
                None,
                Some(REASON_CANCELLED),
                ttl_ms,
                started.elapsed().as_millis() as i64,
                &view,
            ));
        }

        let view = load(&target)?;
        if view.free() {
            // The grant is appended, then read back from the chain by its
            // digest: the fold is the authority, never the append.
            let acquired_ms = journal::now_ms();
            let digest = journal::append_lease_row(
                &target,
                &holder,
                scope.as_deref(),
                "working",
                acquired_ms,
                acquired_ms + ttl_ms,
            )?;
            let view = load(&target)?;
            let grant = view.history.iter().rev().find(|record| record.digest == digest);
            return Ok(wait_report(
                &target,
                &holder,
                &scope,
                grant,
                None,
                ttl_ms,
                started.elapsed().as_millis() as i64,
                &view,
            ));
        }

        // The budget is checked after the free check: a target that frees
        // at the budget's edge still grants — the wait succeeded.
        if started.elapsed() >= budget {
            let waited_ms = started.elapsed().as_millis() as i64;
            return Ok(wait_report(
                &target,
                &holder,
                &scope,
                None,
                Some(REASON_BUDGET_EXHAUSTED),
                ttl_ms,
                waited_ms,
                &view,
            ));
        }

        // Park on the store's wake queue with the bounded poll timeout:
        // a same-process lease append wakes this waiter at once, and the
        // budget bounds the wait either way.
        let guard = queue
            .gate
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let (_guard, _) = queue
            .wake
            .wait_timeout(guard, Duration::from_millis(journal::CANCEL_POLL_MS))
            .unwrap_or_else(|poison| poison.into_inner());
    }
}