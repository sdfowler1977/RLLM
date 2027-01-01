# R19 Retention Record: Displaced Remote UI Mirror (v1)

Per R19 retention rules, the earlier host-UI-mirror implementation (`ui` / `action`
commands and `remote_ui` / `remote_events` / `remote_admissible` / `remote_forwards`)
introduced in commit `175c899` and displaced by the typed protocol v2 (`core/remote_api.rs`,
`core/remote/*.rs`, `core/remote_controller.rs`) is preserved here in the review area
rather than permanently deleted.

- `review/remote_mirror_v1_linked_session.rs`: snapshot of `core/linked_session.rs` at commit `175c899`.
- `review/remote_mirror_v1_task_link.rs`: snapshot of `core/task_link.rs` at commit `175c899`.

Replacement coverage is enforced by `core/remote/coverage_tests.rs` (every dispatched core
action and prefix family has a typed command, native controller screen, or documented host
callback). Legacy linked commands (`status`, `send`, `new`, `open`, `approve`, `reject`,
`pause`, `resume`, `cancel`, `settings`) remain active in `core/linked_session.rs` and
`core/task_host.rs` per R21.

Permanent deletion of these retained snapshots requires explicit maintainer approval.
