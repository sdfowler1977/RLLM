# GAP-4 parity

Two items were missing and are built as advisory behavior. The fold still succeeds, the scope write still returns, and neither path opens a dialog or a pending review. The installed phone package was left unchanged: both changes are in-process library behavior.

Host execution used `rustc 1.100.1` on the real module sources. `core/adb_client.rs` was compiled with `rustc --test`. `core/assets.rs`, `core/cold_digest.rs`, and `core/deep_assess.rs` were compiled the same way through a temporary driver because `core/console.rs` imports Unix filesystem APIs and does not link on this Windows host. After rebase, `rustc --target aarch64-unknown-linux-gnu --test --emit=metadata core/console.rs` stops in `core/activity_chain.rs` (eight `E0308` borrow errors). That file arrived on origin/main in `80bd405`. None of the eight errors are in this lane's files.

| V# | Verdict | RLLM file + symbol | Commit or owner-rule reason | Test log |
| --- | --- | --- | --- | --- |
| V1 | PRESENT | `core/campaign.rs` `execute` action `add_intents` | Already on origin/main. An open direction with the same normalized summary and the same parent is refused locally. An unverified journal skips the check. The intent record has no asset list; the parent is the share key. | Not re-executed here. The refusal tests live in `core/campaign.rs` (`repeat_direction_tests`). |
| V2 | BUILT | `core/assets.rs` `execute` action `add_scope`; `core/adb_client.rs` `platform_endpoints` | `f2d72899ac70dd0dec806dc179a686cad0dab5e2` Advisory only. A configured device-debugging endpoint is left out of scope. Other entries in the same call are stored. A poisoned endpoint book returns nothing, so the write proceeds. A bare host is still a target. | `a_recorded_endpoint_is_listed_until_it_is_released` ok; `an_empty_host_or_a_zero_port_is_not_recorded` ok; `a_configured_debugging_endpoint_is_an_advisory_and_is_not_stored` ok; `an_unlisted_endpoint_keeps_the_ordinary_scope_check` ok. Pending stays null and the dialog stays empty. |
| V3 | EXCLUDED | No profile lister added | Credential trio. Secret profile fields stay closed. | Not built. |
| V4 | PRESENT | `core/traffic_map.rs` `surface_params` | Already on origin/main. Valid names are kept from a partial query or form body. | Not re-executed here. The function is on origin/main. The module tests do not call it. |
| V5 | PRESENT | `core/traffic_map.rs` `decode_body` / `inflate_raw`; `core/png_inflate.rs` `decode_raw_bounded` | Already on origin/main. Identity comparison accepts a headerless deflate body. | Not re-executed here. The decode path is on origin/main. |
| V6 | PRESENT | `core/repeat_watch.rs` `observe` | Already on origin/main. Signature is the inner tool name plus canonical JSON arguments. Repeat and failure streaks default to 3. The row is advisory and does not pause or prompt. | Not re-executed here. Tests `three_identical_calls_with_the_same_response_log_one_advisory`, `a_changed_response_or_argument_resets_the_repeat_streak`, and `three_failures_log_a_failure_advisory_under_the_inner_server_tool_name` live in `core/repeat_watch.rs`. |
| V7 | EXCLUDED | `core/generation_controls.rs` `extra_body` already merges a non-secret object for the responses protocol | Owner rule: no model-profile registry, credential basis. Existing code was left in place. | Not extended. |
| V8 | EXCLUDED | None | Infra and no-sandbox. Filesystem isolation policy was not built. | Not built. |
| V9 | BUILT | `core/cold_digest.rs` `output_cap` / `fold`; `core/cold_digest_model.rs` `plan_for_cap` | `e3453ca9be4f0da971a7c1d33d3491e5c0049f8e` The journal already refused a digest body past 240 bytes. A smaller compaction-connection output cap now tightens the summary and sets `advisory`. A larger cap stays inside that journal limit. A missing or unreadable cap keeps the journal limit and does not refuse the fold. `ask` and `pending` stay false. | `a_tighter_summary_cap_shortens_the_body_and_a_wider_cap_keeps_it` ok; `a_profile_output_cap_shortens_the_fold_and_marks_it` ok; `an_unreadable_cap_keeps_the_journal_limit` ok; `a_wider_output_cap_stays_inside_the_journal_body_limit` ok; `fold_cold_nodes_and_expand_restores_one` ok. |
| V10 | EXCLUDED | None | Gate. There is no target-approval layer to skip. | Not built. |
| V11 | PRESENT | `core/risk_guard_model.rs` `target_supplied_execution_signal` | Already on origin/main. Four advisory signal ids: `target_supplied_loader`, `startup_hook`, `install_from_target`, `command_helper`. `core/risk_guard.rs` `gate` returns Ok. | Not re-executed here. The signals are logged and do not ask or deny. |
| V12 | EXCLUDED | None | Gate. There is no target-approval lifecycle. | Not built. |
| V13 | EXCLUDED | None | Gate and UI. | Not built. |
| V14 | MISSING-N/A | None | No notification queue with severity labels. | Not built. |
| V15 | MISSING-N/A | None | Same basis as V14. No quiet burst limiter. | Not built. |
| V16 | EXCLUDED | None | Infra. Worker memory for a container runtime. | Not built. |
| V17 | EXCLUDED | None | Infra. In-flight container removal. | Not built. |
| V18 | EXCLUDED | None | Infra. Chart tests. | Not built. |
| V19 | EXCLUDED | None | Infra. Root isolation self-test and key directory. | Not built. |
| V20 | EXCLUDED | None | UI. No web panel. | Not built. |
| V21 | EXCLUDED | None | UI. No findings panel of that kind. | Not built. |
| V22 | EXCLUDED | None | Infra and UI. No task-archive stream. | Not built. |
| V23 | EXCLUDED | None | No planner progress store. `core/work_trace.rs` is a live run book. `core/resource_plan.rs` is page resource planning. | Not built. |
| V24 | EXCLUDED | None | Info. Dependency bumps are not parity. | Not built. |
