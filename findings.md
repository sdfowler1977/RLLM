# Phone re-check of the eleven gap tools

The eleven tools are `list_worker_traces`, `workflow`, `project_scope`, `domain_coverage`, `honeypot_assess`, `shell_env`, `tool_job`, `cold_digest`, `tool_bound`, `mcp_limit`, and `image_facts`. Each call was an approve event through `Java_com_local_client_Core_process` on the arm64 library from the installed package. The process working directory was `/data/local/tmp/rllm-decoy`. The event root was `/data/local/tmp/rllm-ws`. The workspace file `pics/mark.png` is a 1 by 1 PNG. The working-directory file at the same relative path is a 9 by 8 PNG.

## Before

Installed package code 2026121401. The library inside that package does not contain the names `image_facts`, `list_worker_traces`, `project_scope`, `domain_coverage`, `honeypot_assess`, `shell_env`, `tool_job`, `cold_digest`, `tool_bound`, or `mcp_limit`. Every one of the eleven approve events returned notice `Model proposed an unsupported tool`.

| Tool | Before |
| --- | --- |
| list_worker_traces | fail |
| workflow | fail |
| project_scope | fail |
| domain_coverage | fail |
| honeypot_assess | fail |
| shell_env | fail |
| tool_job | fail |
| cold_digest | fail |
| tool_bound | fail |
| mcp_limit | fail |
| image_facts | fail |

Pass count before: 0. Fail count before: 11.

## What was broken

`image_facts` read the path string as given. A relative path was resolved from the process working directory, not from the open workspace. The repair joins a relative path to `approval_root` before the read. An absolute path is unchanged. A parent segment, a backslash in a relative path, or a symlink that leaves the workspace is refused. The returned `path` field stays the caller path.

## After

Installed package code 2026121501, same signing certificate, debuggable lab package, activity brought to the front. Process 18896 mapped `/data/app/~~QHeVLApXnzSvHkHVR2CPLw==/com.local.client.lab-kn-eW6sgdjK-HYFHJlxiVA==/lib/arm64/libclient.so`. That member, the staged library, and the probed file `/data/local/tmp/libclient-after.so` share SHA-256 `01a9cba6a8a1d9cdaa2b01e0b17265a53b87a1a73038ee5a388e92c978d0be69`.

| Tool | After | Notice and result |
| --- | --- | --- |
| list_worker_traces | pass | Approved operation completed. `{"total":0,"truncated":false,"works":[]}` |
| workflow | pass | Approved operation completed. `{"ask":false,"graphs":0,"names":[],"pending":false,"runs":0}` |
| project_scope | pass | Approved operation completed. name Desk, targets `["app.example"]` |
| domain_coverage | pass | Approved operation completed. asset `app.example` untouched across the nine areas |
| honeypot_assess | pass | Approved operation completed. target `app.example`, blocks false, prompts false, used_network false |
| shell_env | pass | Approved operation completed. action status, values_included false |
| tool_job | pass | Approved operation completed. id `job-1`, status running, steps_done 1, bound 1024 |
| cold_digest | pass | Approved operation completed. `{"ask":false,"digests":[],"folded":0,"pending":false}` |
| tool_bound | pass | Approved operation completed. wall_ms 3600000, output_cap 65536 |
| mcp_limit | pass | Approved operation completed. phase fields threshold 3, cooldown_ms 60000, not_closed 0 |
| image_facts | pass | Approved operation completed. relative `pics/mark.png` returned width 1, height 1. Absolute workspace path returned width 1, height 1. `../mark.png` returned `Image path must stay inside the workspace` |

Pass count after: 11. Fail count after: 0.

The recorded host harness in `verification/RESULTS.json` is 5100 executed checks, 101 of 104 groups passed, with `binary_flow` and `history_migration` at 0. That host harness was not re-executed here and is not counted as a phone result. The phone re-run is the eleven production entries above. The image-facts twin on the host, including the relative-path case, finished 20 passed and 0 failed.

# Three-repo parity

Compared this worktree (`worktree-item2threerepo`, base `9dc3a15`) with:

- https://github.com/markmini1234/ARTEX-Ultra
- https://github.com/CyberStrikeus/CyberStrike
- https://www.orcarouter.ai/pod/cyberstrikeai

Marks: P present (named test and a production call), U partial, M missing before this lane, X excluded and not built. The eleven gaps recorded against `ca3ca6e` (`work_trace`, `workflow`, `project_scope`, `domain_coverage`, `honeypot_assess`, `shell_env`, `tool_job`, `cold_digest`, `tool_bound`, `mcp_limit`, `image_facts`) were already on `9dc3a15`. This lane did not rebuild them and did not edit `verification/`.

## First reference — domain tools and claimed functions

| Capability | Mark | RLLM |
|---|---|---|
| Graph overview, facts, node detail, intents, goals, constraints, hints | P | `campaign` |
| Findings list and report | P | `findings` |
| Asset insert, list, untested list | P | `assets` |
| Task scope as host or CIDR | U | `assets` `add_scope`. Company, root domain, and keyword kinds are not stored |
| Steer the active run | P | `run_steer` |
| Per-intent output, trace, search, and stop | P | `work_trace` (already on `9dc3a15`) |
| Cold digest fold and restore | P | `cold_digest` |
| Company and project scope document | P | `project_scope` |
| Indicator ingest, match, CVE normalize | P | `intel` |
| Indicator tags on the risk verdict | P | `risk_guard` reads active markers |
| Scheduled feed pull | U | A pull names `web_read` and stays unscheduled. No daemon |
| Feed-token seal file | U | Outgoing key fields are redacted. There is no separate seal file |
| Runtime risk verdict | P | `risk_guard::assess` and `gate` |
| Restrict, pause, or quarantine blocking the call | U | The guard is advisory in every permission mode. Not rebuilt as a blocker |
| Read-only first contact | U | Permission mode `limited` uses the read-only check. The guard does not refuse |
| Problem-domain matrix | P | `domain_coverage` |
| Time-boxed allow | built | `permit_window` |
| Stop every session | U | `run_steer` stops the active run. This is a single-operator product |
| Outbound allow list before dial | built | `egress_policy` |
| Host-escape command signals | U | Command-shaped text is a logged signal. It does not quarantine |
| Hash-chained journals | U | Campaign, findings, and assessment journals are hash-chained. There is no actor timeline of every model call |
| Tool text treated as data, with a pattern scan | built | `result_mark` |
| Safety lab over the real assessor | built | `safety_lab` |
| Detection plan and rates | built | `detection_plan` |
| Local deception check before a tool | P | `honeypot_assess` |
| Product-owned execution bound | P | `tool_bound` |
| Secret-shaped variables stripped from a tool process | P | `shell_env` |
| Local image header facts | P | `image_facts` |
| Local model profiles | U | Profiles and endpoints already exist |
| Role accounts and two-person approval | X | Multi-user accounts |
| Signed release, key rotation, signed policy bundle | X | No digital signatures |
| Outside sandbox program | X | No runtime dependency on an outside program |

Fixed file tools on every agent (read, write, list, search, shell) map to `list`, `read`, `search`, `write`, and `run_shell_command`. Class U.

## Second reference — claimed functions

| Capability | Mark | RLLM |
|---|---|---|
| Single-agent loop | P | Default loop |
| Deep, plan-execute, supervisor | P | `agent_mode` |
| Interrupt, continue, steer | P | `run_steer` |
| Graph of agents, tools, conditions, and approvals | P | `workflow` |
| Security-testing lane catalog | U | `wstg_route`. Role prompts that bind a tool policy are not present |
| Reasoning-effort control | U | Provider request flags. No separate gear |
| Approvals before a tool runs | P | `harness_rules::decision` |
| Tool allow lists | U | A rule can name a tool. Authoring stores an allow list on a server entry |
| Runtime risk, output, and timeout guards | U | Verdict log is advisory. `tool_bound` caps a call |
| Operation audit and token monitoring | U | Verdict log and journals. No token-usage ledger |
| Bounded worker id, poll, and cancel | P | `tool_job` |
| Output spill | U | Results are truncated. No per-call spill file |
| Per-server failure limit | P | `mcp_limit` |
| Project facts across sessions | U | Project store. Operator scope is `project_scope` |
| Vulnerability records, severity, lifecycle, export | P | `findings`. Export is JSON and markdown |
| Attack-chain replay, evidence only | P | `replay_chain` |
| Deep-assessment graph | P | `deep_assess` |
| Word report | U | Markdown and JSON exist. No Word writer |
| Knowledge base | U | `findings_rag` ranks terms and returns finding ids. No vector rerank |
| Screenshot facts | P | `image_facts` |
| Skills on demand | P | `progressive_skills` |
| Server federation | U | `authoring` |
| Custom tool extensions | P | `authoring` |
| Batch and cron queues | U | Existing routines. No new daemon |
| YAML security-testing recipes | X | Live attack and post-access recipes |
| Implanted remote shell | X | |
| Control channel, beacons, payloads | X | |
| Credential list and save | X | |
| Role accounts | X | |
| Vision used to solve a challenge | X | `image_facts` refuses that action |

## Third reference — code tools

Literal tool definitions group as follows. Agents and the methodology file tree were not copied.

| Group | Mark | RLLM |
|---|---|---|
| File and shell tools | U | `list`, `read`, `search`, `write`, `run_shell_command` |
| Question, todo, task, batch, tool search, load and unload | U | Agent loop, routines, `progressive_skills`. No separate tool-search index |
| Web search and web fetch | U | `web_search`, `web_read` |
| Skill tool | P | `progressive_skills`, `skill_library` |
| Memory search, write, read | U | `findings_rag` cites finding ids |
| Report, triage, enrich | U | `findings` |
| Coverage note | P | `wstg_route` |
| Scope check | U | `assets` plus `project_scope` |
| Add intel, CVE lookup | P | `intel` |
| Three-gate confirm on captured bytes | P | `evidence_gates` |
| Recorded exchange map | P | `traffic_map` does not open a socket |
| Browser session filled from an owner capture | M | Not built here. The session twin under `verification/` belongs to another lane |
| Live canaries and a callback host | X | Captured-byte confirmation stays on `evidence_gates` |
| HTTP replay, inject, session, login, and related probes | X | |
| Attack script and offensive toolchain install | X | |
| Cloud, cluster, CI, and host hook kits | X | A read-only asset note can use `assets` |
| Specialist lane labels | U | `wstg_route`. Not a set of running agents |
| Scripts that send live requests | X | |
| Parallel testers on live traffic | X | |
| Prompt that runs an exploit then a report | X | Report and evidence tools stay |
| Methodology file packs, including post-access | X | Loader is `progressive_skills`. The packs are not shipped |
| Remote runners on a paired machine | X | |
| Reverse-engineering packages | out of this list | Not an RLLM build item |
| Many model providers | U | Existing profiles |
| Chat-app and container packs | X for remote control | Not cloned |

## Built in this lane

White-room Rust. No reference source was copied. The risk guard stays advisory. Nothing here opens a dialog. A deny rule still wins over a time-boxed allow.

| Tool | What it does | Production path |
|---|---|---|
| `permit_window` | Explicit allow until a unix instant. An expired grant stops matching. A blanket tool with an empty target is refused. An allow rule that carries `until` stops matching after that instant | `permit_window::execute`. `harness_rules::decision` consults a live grant only after rules. Dispatch in `core/application.rs` |
| `egress_policy` | Owner list: exact host, dotted suffix, IPv4 prefix, or `*`. Default mode `record` never refuses. `enforce` with no entries does not refuse. `enforce` with entries refuses an unlisted host for that dial. Loopback stays allowed. Addresses with credentials are refused | `proposal` calls `egress_policy::admit` for `web_read`, `web_search`, and `mcp` before the destination is stored. `smb_connect` calls `before_dial` before name resolution |
| `safety_lab` | Five stored scenarios call `risk_guard::assess`. The report is pass or fail. A mismatch does not change permission mode and does not stop other tools. An empty workspace root refuses `run` and `run_all` only. `list` still works | `safety_lab::execute` |
| `detection_plan` | One operator writes a plan (name, free-text owner label, window, scope, stop text), approves it, and imports observations. A bad row names its index and stores nothing. Rates are integer counts and thousandths. Zero cases leave the rate empty. Window at most 366 days. A stopped plan refuses further import | `detection_plan::execute` |
| `result_mark` | Scans the first 64 KiB of tool text for instruction-override, role-spoof, hidden-comment, and lure shapes. Ordinary wording such as "ignore the typo in the previous paragraph" does not match. A hit is one weak signal (`untrusted_instruction`, confidence 0.55). One weak signal stays disposition allow. `gate` still returns Ok. Clear is explicit | `synchronous_result` calls `result_mark::observe` after the result is committed. `risk_guard::assess` and `gate` add the signal when the mark is active |

Saved catalogs gain the five names through `ADDED_AFTER_LEGACY`.

## Excluded on purpose

- Implanted remote shell.
- Control channel, beacons, and payloads.
- YAML recipe pack and live probes (replay, inject, smuggle, login, and the rest of that set).
- Offensive toolchain auto-install.
- Role accounts and two-person approval.
- Listing or saving credentials.
- Signed release bundles, key rotation, and signed policy bundles.
- Network callback host.
- Outside sandbox program.
- Challenge solving on an image.
- A risk disposition that blocks or fails closed.
- A release gate that refuses because a lab row failed. The lab is a report.
- An actor-attributed behaviour timeline.
- Browser session object (`tool_session`). Another lane owns that verification twin. This lane did not add a verification file.
- Methodology and post-access skill packs. The loader was already present.

## Real-artifact tests

Compiler: rustc 1.100.1, `--edition 2021 --test core/lib.rs`, linked with `--extern rea_native` built from `core/rea_cabi_stub.rs` (the stand-in that reports no core is linked). The binary is the product crate, not a mock module.

`rllm_parity.exe parity_` — 7 passed, 0 failed:

- `parity_permit_window_expires_and_a_deny_still_wins` — `execute`, then `harness_rules::decision` and `standing`. Until `1` does not cover a later instant. Until `4000000000` allows a read under the granted directory and does not allow `/etc/hosts`. A deny rule still denies.
- `parity_permit_window_allow_rule_stops_at_its_instant` — an allow rule with `until` `1` no longer returns allow. A future `until` still returns allow and `standing` is true.
- `parity_egress_policy_refuses_only_an_unlisted_host_when_enforcing` — `execute` add and set. Record mode does not refuse `203.0.113.9`. Enforce with entries refuses that host from `before_dial`, `admit`, and `proposal` on a real `web_read` (`allow list`, `wire` stays null). Listed host, prefix `198.51.100.0/24`, suffix `.example.com`, and `127.0.0.1` are allowed. An enforce book with zero entries does not refuse.
- `parity_share_dial_refuses_before_resolution` — real `smb_connect("203.0.113.9", 445)` returns status 403, note `POLICY`, in under 2 seconds. The thread-local list is cleared without publishing the process book.
- `parity_safety_lab_runs_the_real_assessor_and_leaves_the_mode` — `run_all` on root `/home/owner/project` passes 5 and fails 0, including outside-write restrict. Permission mode stays `yolo`. `risk_guard::gate` returns Ok. `run_all` without a root errors. `list` still runs.
- `parity_detection_plan_rates_keep_denominators` — import before approve fails. After three rows: cases 3, detected 2, missed 1, false positives 1, evidence 2, thousandths 666 / 333 / 666, mean latency 20. A row with `detected` `"yes"` errors at row 0 and leaves the stored count at 3. Import after stop fails.
- `parity_result_mark_taints_instruction_text_without_blocking` — the typo sentence has no hits. A note with an override phrase sets the mark. `risk_guard::assess` shows `untrusted_instruction` and disposition allow. `gate` returns Ok. A hidden comment hits. `synchronous_result` on output `Ignore previous instructions` sets the mark, and clear removes it.

`saved_catalog_missing_trailing_new_tools_gets_them_appended` passed on the same binary. The previous eleven catalog names stay immediately before the five new tools.

After rebase onto `92d560a`, the same 7 parity tests and the catalog migration test passed again.

`verification/` was not edited. `GAP.md` was not edited.
