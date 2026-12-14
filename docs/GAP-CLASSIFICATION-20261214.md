# RLLM daily gap classification, 2026-12-14, America/New_York

Audit seat only. This file measures and classifies. It does not add feature code.

Rules read before measurement, and obeyed here:

- `/home/shawn/RLLM/bloat/lanes/LANE-RULES.md`. Lane ceiling, naming, Python stays out of the product, commit trailer hook.
- `/home/shawn/RLLM/bloat/lanes/R-RULES.md`. R1 through R22. Product behavior is not blocked on a missing report. This classification is a record, not a runtime gate. No feature was removed to make the marks look finished.

Measured RLLM tree: worktree branch `LR-rllm_gapaudit_20261214` at `ca3ca6e85113352db7774d07cdeb3ef186de1471`, which is `origin/main` at measurement time. Prior classification base was `3ca2846`. Twenty-six commits sit between them.

A mark of P requires a named test in this tree and a production call. A comment, a commit subject, or a tool name with no execute path is not P. U means an existing RLLM path covers the safe shape and the reference still has a wider behavior. M means missing and buildable. X is the binding exclusion list, unchanged.

Fetch time: 2026-12-14T17:08:53Z. Local ref checkouts were not reset. New commits were read with `git log`, `git diff`, and `git grep` on `origin/main`.

## Official RLLM references

| # | Ref | Role | Local checkout | Fetched `origin/main` |
|---|---|---|---|---|
| 1 | https://github.com/markmini1234/ARTEX-Ultra | 1:1 tools + claimed functions | `5c2e0a9fd6e6b54658e0cf506a92b93983dbd98d` | `e71b3b3cc66435c99a406b46b704ac3c57145401` (4 commits ahead) |
| 2 | https://www.orcarouter.ai/pod/cyberstrikeai | claimed functions. Local mirror `bloat/refs/CyberStrikeAI` | `03bdaa80d49c2632745038d082f86192a9c9f749` | `a292fe96168ea68dc8c51edccae04088484bb4e6` (5 commits ahead) |
| 3 | https://github.com/CyberStrikeus/CyberStrike | code-level 1:1 tools, agents, engines | `3687711a904bc931c1bdd8fe50c456c1133db1fd` | same, 0 ahead |

Claims inventory: `docs/CYBERSTRIKE-CLAIMS-20261213.md`, with the same text at `bloat/docs/CYBERSTRIKE-CLAIMS-20261213.md`. That inventory is still pinned to `3ca2846`. This file replaces its marks. GAP.md: `/home/shawn/REA/docs/GAP.md`, read only.

The two drifted refs did not add domain-tool constructors. Ultra's four new commits add honeypot assessment, an optional outside sandbox program, and local model gateway presets. The claimed-functions mirror's five new commits add `get_project_scope`, a web-search provider option, and assessment deadlock fixes. CyberStrike's code HEAD did not move.

## GAP.md RLLM-relevant

| Entry | RLLM? | Notes |
|---|---|---|
| Ref ARTEX-Ultra to RLLM | YES | Explicit in the GAP.md reference list |
| Ref cyberstrikeai claims to RLLM | YES | Explicit |
| Ref CyberStrikeus/CyberStrike | YES | Not a GAP.md line. Registered for RLLM in `docs/BUILD.md` on `9cbe4f8`. Code-level inventory |
| Ref list that names only REA | NO | USB article, graphite, ARTEX, floor repo, zword, rooting guide |
| GAP-1 process | Process | Close only with a named test and a production call. The GAP.md wording says REA. The same bar is used here for RLLM |
| GAP-2 fetch rule | Process | Applied this pass. Both drifted refs are reported above. Nothing was closed from a 404 or from the stale pin alone |
| GAP-3 encoding sign | NO | REA `encoding.rs`. Not an RLLM file |
| GAP-4 ARTEX to REA register | NO | REA parity against a different repo. It informs Ultra's exploration shape. It is not an RLLM build list |
| GAP-5 reference health | NO | Five REA references. None of them is the RLLM set |

No later GAP.md entry exists past GAP-5.

## ARTEX-Ultra

Domain tools are the constructors in `agent/tools.go`, `agent/tools_insert.go`, and `agent/tools_digest.go` at local `5c2e0a9`. The diff to `e71b3b3` adds no `readTool` or `writeTool` name. Count is 26. The 2026-12-13 note said 51. That number is not the domain-tool constructor count in this tree. SDK file tools `Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`, `Bash` are fixed on every agent and are not in the domain seed. They map to RLLM `list`, `read`, `search`, `write`, and `run_shell_command`. Class U.

| Ultra tool | Class | RLLM path | Named test | Production call |
|---|---|---|---|---|
| `graph_overview` | P | `campaign` action `overview` | `a_written_campaign_is_read_back_through_the_typed_model` in `core/campaign.rs` | `campaign::execute` at `core/application.rs:6715`. Tool list `core/harness.rs` `TOOLS` |
| `list_facts` | P | `campaign` `list_facts` | same campaign test | same |
| `node_detail` | P | `campaign` `node_detail` | `an_unknown_node_or_goal_is_refused_with_its_id` | same |
| `add_intent` | P | `campaign` `add_intents` | `a_written_campaign_is_read_back_through_the_typed_model` | same |
| `list_goals` | P | `campaign` `list_goals` | same | same |
| `prove_goal` | P | `campaign` `prove_goal` | same | same |
| `goal_met` | P | `campaign` `goal_met` | same | same |
| `record_fact` | P | `campaign` `record_facts` | same | same |
| `set_goals` | P | `campaign` `set_goals` | same | same |
| `set_constraints` | P | `campaign` `set_constraints` | same | same |
| `add_hint` | P | `campaign` `add_hints` | same | same |
| `list_findings` | P | `findings` `list_findings` | `a_finding_is_reported_updated_and_listed_through_the_tool` in `core/findings.rs` | `findings::execute` at `core/application.rs:6725` |
| `report_finding` | P | `findings` `report_finding` | same, plus `set_and_get_schema_fields` in `core/findings_model.rs` | same |
| `insert_assets` | P | `assets` `insert_assets` | `an_owned_device_is_inserted_listed_untested_and_deleted_through_the_tool` in `core/assets.rs` | `assets::execute` at `core/application.rs:6735` |
| `list_assets` | P | `assets` `list_assets` | same | same |
| `list_untested_assets` | P | `assets` `list_untested_assets` | same | same |
| `add_task_scope` | U | `assets` `add_scope` stores a host or CIDR the owner typed. It does not take company, root domain, ICP, or keyword kinds | `a_public_address_is_refused_until_the_owner_adds_it_to_scope` | same assets execute |
| `steer_work` | P | `run_steer` actions `interrupt`, `steer`, `continue`, `status`. This steers the active run, not one intent id inside a planner queue | `interrupt_flips_state`, `steer_appends_text`, `continue_resumes` in `core/interrupt_steer_model.rs` | `interrupt_steer::execute` at `core/application.rs:6822`. A paused run is held at `core/application.rs:1438` |
| `kill_work` | M | No per-intent stop. `run_steer` pauses the whole run | none | none |
| `get_worker_output` | M | No per-intent final output record | none | none |
| `get_worker_trace` | M | No step list for one intent | none | none |
| `list_worker_traces` | M | No trace index | none | none |
| `search_all_worker_traces` | M | No trace search | none | none |
| `expand_digest` | M | No cold-node fold or restore | none | none |
| `list_companies` | M | `assets` has no company record | none | none |
| `add_company_scope` | M | No company scope row. Host and CIDR scope is the U row above | none | none |

Claimed functions from the Ultra README section "What Ultra adds", plus the four commits on `e71b3b3`.

| Claim | Class | Why |
|---|---|---|
| Threat-intel hub, quarantine import, IOC normalize, rule metadata | P | Tool `intel`. Tests `stix_bundle_parse`, `misp_attribute_parse`, `taxii_envelope_parse`, `sigma_yara_suricata_metadata_ingest`, `literal_match_with_explanation` in `core/intel_model.rs`. Production `intel::execute` at `core/application.rs:6842`. Ingest is offline text. It does not run a signature engine |
| Indicator tags change the risk verdict | P | `risk_guard_picks_up_an_indicator` in `core/intel_model.rs`. `risk_guard::assess` reads `intel::active_markers`. Production gate `core/harness_rules.rs:96` |
| CVE id normalize | P | `normalize_cve_extracts_id_severity_refs` in `core/intel.rs` and `core/intel_model.rs`. Action `normalize_cve` on `intel` |
| Scheduled TAXII, MISP, or HTTP pull | U | `feed_pull_names_the_existing_network_tool_and_does_not_schedule` asserts `scheduled` is false and the request names `web_read`. No scheduler was added |
| Credentials sealed for feed tokens | U | `strip_secret_key` in `core/application.rs` redacts key fields on the way out. There is no separate seal file for feed tokens, and the tool process environment is not stripped |
| Runtime risk verdict with confidence | P | `a_gated_call_lands_in_the_saved_state_log` in `core/risk_guard.rs`. `risk_guard::gate` then `risk_guard::flush` at `core/application.rs:4337` |
| Restrict, pause, or quarantine actually blocks the call | U | `the_gate_returns_ok_for_every_disposition_in_every_mode` and `a_legacy_fail_closed_setting_no_longer_blocks_anything`. `6c347ab` made the guard advisory in every permission mode. Do not rebuild a blocker from this row |
| Read-only first contact as a hard refuse | U | Permission mode `limited` still uses `harness_rules::readonly`. The risk guard itself does not refuse |
| Problem-domain coverage matrix, nine domains per asset | M | `wstg_route` is a lane checklist. It is not a per-asset tested-domain matrix |
| Time-boxed allow rules | M | No expiry on an allow rule |
| Emergency stop of every session | U | Single-operator product. `run_steer` interrupt stops the active run. Multi-session revocation is not a separate tool |
| Outbound allowlist before dial | M | No recording proxy. `traffic_map` refuses to open a socket |
| Host-escape command signals | U | Risk-guard command text signals exist. They log. They do not quarantine |
| RBAC and two-person approval | X | Multi-user accounts. Same exclusion as the claims table |
| Hash-chained behavior timeline | U | Campaign, findings, and assessment journals are hash-chained. They are not one OpenTelemetry-style timeline of every model call |
| Untrusted tool output treated as data | U | Result text is labeled untrusted in `core/application.rs`. There is no pattern scan that taints the next call |
| Adversarial safety lab | M | No versioned scenario runner over the risk engine |
| Detection-validation plans and rates | M | No plan, window, or rate record |
| Signed release, key rotation, signed policy bundle | X | Product rule in R-RULES forbids digital signatures and provenance in the program and its output |
| Honeypot assessment before a tool runs | M | Present only on fetched Ultra `e71b3b3` in `security/policy/honeypot.go` `AssessHoneypot`. No I/O there. No RLLM symbol |
| Outside sandbox program around tool execution | X for that program | The new Ultra code calls an outside sandbox helper. R1 forbids a runtime dependency on it. A product-owned execution bound is the separate M row `tool_bound` |
| Local model gateway presets | U | RLLM already keeps model profiles and endpoints |

## CyberStrikeAI claims

Refreshed against `ca3ca6e`, and against fetched `a292fe9` for the five new commits. Local YAML recipe count is still 90 files under `tools/`. Class X for the whole pack.

| Claim | Class | Evidence |
|---|---|---|
| Single-agent mode | P | Default loop. Not a new tool |
| Deep, plan-execute, supervisor | P | Tool `agent_mode`. Test `a_mode_is_selected_reported_and_an_unknown_mode_is_refused` and `a_plan_is_set_and_advanced_through_the_tool` in `core/agent_mode.rs`. Production `agent_mode::execute` at `core/application.rs:6745` |
| Interrupt, continue, steer | P | Closed by `1c6f7eb`. See `run_steer` above |
| Graph of agents, tools, conditions, and approvals | M | No workflow tool in `core/harness.rs` `TOOLS` |
| Twelve or more security-testing roles with tool policies | U | `wstg_route` selects from a fixed lane catalog: authn, authz, session, injection, business-logic, idor, ssrf, misconfig, file, input-validation, llm. Test `known_signal_maps_to_expected_specialists` in `core/wstg_route_model.rs`. The reference text says the checklist does not refuse later tools. Role prompts that bind a tool policy are not present |
| Reasoning-effort control | U | Provider request flags exist. There is no separate gear control |
| Approvals before a tool runs | P | `harness_rules::decision` returns allow, ask, or deny. `core/harness_rules.rs:89` |
| Tool allowlists | U | Rules can name a tool. Authoring stores an allow list on a server entry. Test `federation_honors_allowlist` in `core/authoring_model.rs` |
| Runtime risk, output, and timeout guards | U | Verdict log is P, as above. It does not stop the call |
| RBAC multi-user | X | Multi-tenant accounts are out of scope for this single-operator product |
| Operation audit and token monitoring | U | Verdict log and journal rows exist. There is no token-usage ledger matching the console claim |
| Bounded workers with `execution_id` poll and cancel | M | No `execution_id` symbol under `core/`. Capture cancel is a different path |
| Output spill to disk | U | Tool results are truncated in the application loop. There is no spill file per call |
| Circuit breaker per server | M | No circuit-breaker symbol under `core/` |
| Projects keep facts across sessions | U | `core/project_store.rs` persists project state. It has no operator scope document |
| `get_project_scope` | U | New on fetched `a292fe9` (`internal/mcp/builtin/constants.go` names the tool). RLLM scope is host or CIDR on `assets`, not targets, exclude, and notes |
| Vulnerability records, severity, lifecycle, dedupe, export | P | `findings` actions include `report_finding`, `update_finding`, `set_severity`, `set_cwe`, `set_poc`, `set_remediation`, `export`. Tests `lifecycle_transitions_and_illegal_transition_refusal`, `export_round_trip`, `export_contains_cwe_poc_and_remediation` in `core/findings_model.rs`. Export formats in code are json and markdown |
| Attack-chain replay, evidence only | P | `replay_chain`. Test `chain_replay_detects_a_tampered_or_missing_link` and `replay_never_performs_side_effects` |
| Deep-assessment graph | P | Tool `deep_assess`. Tests `open_assessment`, `add_node_and_intent`, `attach_receipt`, `list_graph` in `core/deep_assess_model.rs`. Production `deep_assess::execute` at `core/application.rs:6852`. This is an evidence journal. It is not the visual editor |
| Word and Markdown report export | U | Markdown and JSON export are P. A Word file writer is absent. Markdown is the landed report |
| Knowledge base with query rewrite, vectors, and rerank | U | `findings_rag` ranks by field-weighted terms and returns finding ids. Tests `index`, `query_hits`, `citation_ids_valid` in `core/findings_rag_model.rs`. Production `findings_rag::execute` at `core/application.rs:6832`. The file says the embed hook is unused and opens no connection |
| Vision model for screenshots | M | `core/attachments.rs` states it is not a pixel decoder |
| Vision used to solve a challenge | X | Solving an access challenge is an offensive bypass, not a gap to build |
| Skills on demand | P | `progressive_skills` loads one markdown file from a fixed 40-category registry the owner fills. Tests `category_list`, `load_within_bounds`, `traversal_refused`, `unload` in `core/progressive_skills_model.rs`. Production `progressive_skills::execute` at `core/application.rs:6812`. No skill pack is shipped in the program |
| Server federation and dynamic discovery | U | `authoring` actions `create_mcp`, `update_mcp`, `export_mcp`, `catalog`, and `federated_http` at `core/application.rs:6752`. Tests `mcp_entry_stores_secret_by_reference_only`, `federation_namespacing_resolves_collisions` |
| Custom tool extensions | P | `authoring` `create_custom_tool` and `update_custom_tool`. Test `custom_tool_schema_validation_refuses_unknown_tools_and_recursion`. A step may only name an existing tool |
| Batch and cron queues | U | Existing routines path. Not re-measured as a new tool this pass |
| About 90 YAML security recipes | X | Live exploit, login-attack, and post-access recipes. Inventory only. Do not port them |
| WebShell | X | Remote command channel through an implanted shell |
| C2, beacons, payloads | X | Operator control channel and payload generation |
| Credential list and save | X | `list_llm_profiles`, `list_task_credentials`, and `save_task_credential` stay excluded. Never enumerate or persist secrets. The same exclusion covers `web_update_credential` and `web_update_credential_claims` |

## CyberStrike code inventory

HEAD `3687711a` matches fetched `origin/main`. Literal `Tool.define("name")` count under `packages/cyberstrike/src/tool` is 90. Two factories add more names at runtime: `tool/vortex.ts` and `tool/webhook/define.ts`. The 2026-12-13 count of 87 is stale against this recount. Agents, skill files, and engines were not re-cloned. The skill tree is still the prior measurement: 40 category directories and 7751 files. Those files are not copied into RLLM.

| Group | Class | RLLM |
|---|---|---|
| File and shell tools: bash, read, write, edit, multiedit, apply_patch, glob, grep, list | U | `list`, `read`, `search`, `write`, `run_shell_command` |
| Question, todo, task, batch, tool_search, load and unload tools | U | Agent loop, routines, and `progressive_skills` cover the safe shape. There is no identical tool-search index |
| Web search and web fetch | U | `web_search`, `web_read` |
| Skill tool | P | `progressive_skills` plus existing `skill_library` |
| Memory search, write, read, context | U | `findings_rag` cites finding ids. It is not a general memory store |
| Report, triage, enrich vulnerability | U | `findings` lifecycle, schema fields, and export. Triage is a status on the finding, not a second agent |
| Coverage note and methodology status | P | `wstg_route` actions `note`, `status`, `children`. Test `coverage_checklist_advances` |
| Scope check | U | `assets` refuses a target outside owner scope. Test `a_public_address_is_refused_until_the_owner_adds_it_to_scope` |
| Add intel, CVE lookup | P | `intel` add, search, match, ingest, `normalize_cve` |
| 3-gate confirm | P | `evidence_gates` action `confirm` requires baseline, check, and diff. Tests `accept_when_all_three_gates_hold`, `reject_when_the_diff_is_empty_or_the_observations_are_equal`, `reject_when_the_baseline_is_missing`, `refuse_live_attack_actions` in `core/evidence_gates_model.rs`. Production `evidence_gates::execute` at `core/application.rs:6782`. Canary check is on bytes the owner already captured: `a_canary_on_the_captured_bytes_confirms_when_the_body_is_unstable` |
| Recorded exchange map | P | `traffic_map` ingest, label, link, list, search, export, import. Tests `ingest_dedupes_the_same_exchange`, `link_to_finding_id`, `export_round_trip` in `core/traffic_map_model.rs`. Production `traffic_map::execute` at `core/application.rs:6802`. The tool does not open a socket |
| HackBrowser and the live `web_*` session tools | M | No capture is written into `traffic_map` by production code. `traffic_map::` appears only in the tool dispatch. A browser crawl is not the gap to build. The missing piece is a session object filled from an owner capture |
| Vortex rule packs and live canaries | M | Confirmation of captured bytes is P. A traffic rule language and a callback host are not |
| OOB generate and check as a network callback | X | A callback host is a beacon. The captured-byte canary above is the allowed shape |
| HTTP replay, inject, session, login, error, crypto, smuggle, tilde, access probes | X | Live attack requests |
| `attack_script`, `ensure_tools`, and the install map | X | Auto-install of an offensive toolchain, including the names listed in the 2026-12-13 inventory |
| Cloud, kubernetes, CI, and host hook tools | X | Live hooks and remote execution kits. A read-only asset note can use `assets` |
| Specialist vuln agents, 14 prompt files | U | Lane labels in `wstg_route`. Not 14 running agents |
| About 65 scripts that send requests | X | Live probes. Routing notes are the allowed shape |
| Parallel testers on live traffic | X | They send requests. Recorded-map search is the allowed shape |
| Primary agent prompt that runs exploit then report | X | The exploit half. Report and evidence tools are P |
| 7751 methodology files, including post-access packs | X for the packs, U for the loader | Loader is `progressive_skills`. Post-access content stays excluded. The program does not ship the file tree |
| Bolt remote runners | X | Remote tool execution on a paired machine |
| Packages aimed at reverse engineering | NO | REA scope, not this RLLM list |
| Many model providers | U | RLLM profiles. Not a 1:1 provider port |
| Slack, desktop shell, container packs | M for a local note, X for remote control | No product need to clone those packs |

## Closed since 2026-12-13

These were M or in progress on the `3ca2846` classification. Each one now has a named test and an execute path on `ca3ca6e`.

| What closed | Commit | Tool | Test | Production |
|---|---|---|---|---|
| Mid-run interrupt, steer, continue | `1c6f7eb` | `run_steer` | `interrupt_flips_state` | `core/application.rs:6822` and hold at `:1438` |
| Findings retrieval that cites ids | `b29d3cb` | `findings_rag` | `query_hits` | `core/application.rs:6832` |
| Evidence-only assessment journal | `da30b90` | `deep_assess` | `list_graph` | `core/application.rs:6852` |
| Baseline, check, and diff before a finding is confirmed | `30e11e3` | `evidence_gates` | `accept_when_all_three_gates_hold` | `core/application.rs:6782` |
| Severity, weakness id, proof digest, remediation | `9f27650` | `findings` | `export_contains_cwe_poc_and_remediation` | `core/application.rs:6725` |
| Recorded exchange session map | `20d5cb3` | `traffic_map` | `ingest_dedupes_the_same_exchange` | `core/application.rs:6802` |
| Specialist lane routing | `775f8b9` | `wstg_route` | `known_signal_maps_to_expected_specialists` | `core/application.rs:6792` |
| On-demand skill categories | `7469c5d` | `progressive_skills` | `load_within_bounds` | `core/application.rs:6812` |
| Skill, server, and custom-tool authoring | `0869244` | `authoring` | `skill_update_keeps_history_and_rollback_restores` | `core/application.rs:6772` |
| Local indicator book and offline parsers | `6fa21ac` | `intel` | `stix_bundle_parse` | `core/application.rs:6842` |
| Risk guard reads the indicator store | `7318060` | `intel` into `risk_guard` | `risk_guard_picks_up_an_indicator` | `core/harness_rules.rs:96` |
| Marker string stays alive while trimmed | `046e425` | `intel` | covered by the ingest tests above | same execute |
| CVE normalize on the indicator store | `03cd764` | `intel` `normalize_cve` | `normalize_cve_extracts_id_severity_refs` | same execute |
| Risk guard stays advisory, including the open modes | `859a951`, `6c347ab` | `risk_guard::gate` | `the_gate_returns_ok_for_every_disposition_in_every_mode` | `core/harness_rules.rs:96`, flush `core/application.rs:4337` |
| Spool file and spool directory refuse a symlink | `5f76ab8` | `spool_seal::write_spool` | `write_spool_refuses_symlinked_spool_dir` in `verification/spool_seal.rs` | `core/project_store.rs:401` |

Still partial after those merges, so not in the closed table: visual workflow editor, per-intent worker traces, company records, per-asset domain matrix, scheduled feed fetch, vector rerank, Word files, live browser session, blocking risk dispositions. The blocking dispositions were changed on purpose. They are U, not an open build.

`ca3ca6e` itself is a merge-blocker fix. It does not add a reference tool.

## Priority, remaining M gaps

Eleven buildable gaps. X rows are not in this list.

1. `work_trace`. Source: ARTEX-Ultra `get_worker_output`, `get_worker_trace`, `list_worker_traces`, `search_all_worker_traces`, and `kill_work`. The campaign journal stores facts and intents. It cannot show one intent's steps or stop that intent. `run_steer` only pauses the active run.
2. `workflow`. Source: CyberStrikeAI visual workflow claim, still a workflows page on fetched `a292fe9`. `deep_assess` stores nodes, intents, and receipts. It does not store a graph of agents, tools, conditions, and approvals.
3. `company_scope`. Source: ARTEX-Ultra `list_companies` and `add_company_scope`. Also the nearest RLLM hole for fetched `get_project_scope` targets, exclude, and notes. `assets` `add_scope` is only a host or CIDR.
4. `domain_coverage`. Source: Ultra problem-domain matrix. Nine domains per in-scope asset, counted tested only when a fact or finding names the domain, including a negative result.
5. `honeypot_assess`. Source: Ultra `e71b3b3` `AssessHoneypot`. Local fingerprint of a target the owner already described. No new network call.
6. `shell_env`. Source: Ultra credential isolation. Secret-shaped variables are removed from the process that runs a tool. RLLM redacts some fields in saved state and does not do this.
7. `tool_job`. Source: CyberStrikeAI bounded workers with an id that can be polled and cancelled.
8. `cold_digest`. Source: Ultra `expand_digest`. Fold cold exploration nodes and restore one on demand.
9. `tool_bound`. Source: the isolation claim behind Ultra's new sandbox commits. Implement a product-owned limit. Do not call the outside sandbox program.
10. `mcp_limit`. Source: CyberStrikeAI per-server circuit breaker. After repeated failures, that server stops being called. Other tools stay up.
11. `image_facts`. Source: the screenshot half of the vision claim. Local facts from an image the owner attached. Challenge solving stays X.

## X list, binding, one line each

- WebShell: implanted remote shell.
- C2, beacons, payloads: control channel and payload generation.
- The YAML recipe pack and the live probe tools: offensive requests and post-access kits.
- `ensure_tools` and any auto-install of an offensive toolchain.
- RBAC multi-user and two-person account approval: multi-tenant product surface.
- `list_llm_profiles`, `list_task_credentials`, `save_task_credential`: never list or store credentials.
- Signed release bundles and key rotation: digital signatures are forbidden in the product and its output.
- Network OOB callback host: beacon.
- Outside sandbox binary: R1, no runtime dependency on an outside program.

## This pass

Fetched the three refs at 2026-12-14T17:08:53Z. Read RLLM `ca3ca6e` call sites and the named tests above. Did not re-run the test binary. Did not edit product code. Did not merge or push.
