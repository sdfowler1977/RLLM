# Parity lane

Worktree only. Base is origin/main `0c4a2a30729520a35d883acc9027d7ccd40eb707`. Commit `0c4a2a3` was not reverted. No on-device tool was added, so the installed phone package was not exercised. Each new module was tested with `rustc --edition 2021 --test` after `git rebase origin/main` (already up to date).

Built commits:

- `80bd405056c795bc93928af0ac456c5995cb507b` hash-chained settled-call notes
- `89c110c40979f22e11835317138bebcf455c649f` intake marker that advances only after a usable page
- `7fa351326cd383b28e56bb595ce5558f250f75d5` detection rows from csv, jsonl, or a marked line
- `66d396ab7c0e12150e066c3d41525b8ef9b88074` write-only sealed slot, no reveal

## Sources

- https://github.com/markmini1234/ARTEX-Ultra at `e71b3b3cc66435c99a406b46b704ac3c57145401`. Agent directory and README fetched. Tool names taken from `readTool` / `writeTool` / `readExpTool` / `writeExpTool` string literals in `agent/tools.go`, `tools_insert.go`, and `tools_digest.go` (26 names).
- https://github.com/CyberStrikeus/CyberStrike at `3687711a904bc931c1bdd8fe50c456c1133db1fd`. `packages/cyberstrike/src/tool` listing fetched (104 entries).
- https://www.orcarouter.ai/pod/cyberstrikeai fetched live. The page says the original GitHub repository is no longer available and that the hosted worker runs that tree. A public recipe-filename mirror was listed separately (92 yaml names) and is not the official third repository.

Provider fetches of these sources were not refused.

## ARTEX claimed defenses

| Claim | Verdict | Where |
| --- | --- | --- |
| Threat-intel hub: license, trust, offline stix/taxii/misp/sigma/yara/suricata/csv/text intake, normalize | COVERED | `core/intel.rs` |
| Quarantine plus approval before a rule is active | EXCLUDED | blocking approval gate. `deactivate` exists and does not change the default |
| Scheduled http/taxii/file pull and pagination | PARTIAL | `feed_mark` stores the cursor and advances it only on ok or partial. No interval dialer |
| MISP restSearch and TAXII discovery dialers | PARTIAL | offline ingest in `core/intel.rs`. No live dialer |
| Write-only feed secret, never echoed | BUILT | `66d396a` `core/sealed_slot.rs`. No reveal action. Key file is `slot-seal.key` under the open workspace. A link or a non-directory workspace errors only that put |
| Indicator tags that restrict, pause, or quarantine | EXCLUDED | blocking risk gate. Advisory risk guard stays advisory |
| IOC normalize and dedupe | COVERED | `core/intel.rs` |
| Runtime risk guard that can restrict or quarantine | EXCLUDED | blocking risk gate. Existing guard does not block |
| Artifact-execution approval | EXCLUDED | approval prompt |
| Optional outside-root sandbox | EXCLUDED | outside the program. Owned bound is `core/tool_bound.rs` |
| Strip secret environment on shell | COVERED | `core/shell_env.rs` |
| Read-only first contact that hard-refuses | EXCLUDED | blocking gate. Limited mode remains the existing refusal scope |
| Nine problem domains | COVERED | `core/domain_coverage_model.rs` |
| Time-boxed allow | COVERED | `core/permit_window.rs` |
| Emergency stop of every session | EXCLUDED | global block and multi-user revoke. Single-task stop is `kill_work` and `core/interrupt_steer.rs` |
| Outbound allow-list before dial | COVERED | `core/egress_policy.rs` |
| Host-escape paths that quarantine the task | EXCLUDED | blocking quarantine. Path signatures not copied |
| RBAC and two-person approval | EXCLUDED | multi-user and approval gate |
| Hash-chained behaviour timeline | BUILT | `80bd405` `core/activity_chain.rs`. Wired from settled calls. Redacts secret-shaped detail. Full chain refuses only another append |
| Untrusted instruction mark | COVERED | `core/result_mark.rs` |
| Honeypot assessment that pauses for approval | PARTIAL | `core/honeypot_assess.rs` is advisory and does not pause or prompt |
| Local gateway brand presets | EXCLUDED | brand-named catalog. Connections stay unbranded |
| Safety lab | COVERED | `core/safety_lab.rs` |
| Detection plan rates | COVERED | `core/detection_plan.rs` |
| CSV, JSONL, and syslog observation import | BUILT | `7fa3513` action `import_text` on `detection_plan`. A bad line names its number and stores nothing |
| Signed release, regression gate that refuses, signed policy bundle | EXCLUDED | signatures and a closure gate |

## ARTEX agent tools (26)

| Tool | Verdict | Where |
| --- | --- | --- |
| graph_overview | PARTIAL | `core/campaign.rs`, `core/assets.rs` |
| list_findings, report_finding | COVERED | `core/findings.rs` |
| list_facts, record_fact, list_goals, set_goals, add_intent, prove_goal, goal_met, add_hint, node_detail | PARTIAL | `core/campaign.rs` (facts, goals, hints). No separate graph-node id tool |
| set_constraints | PARTIAL | `core/project_scope.rs`, `core/permit_window.rs` |
| kill_work, get_worker_output, get_worker_trace, search_all_worker_traces, list_worker_traces | COVERED | `core/work_trace.rs` |
| steer_work | COVERED | `core/interrupt_steer.rs` (`run_steer`) |
| insert_assets, list_assets, add_task_scope | COVERED | `core/assets.rs`. Credential fields on insert are excluded |
| list_untested_assets | PARTIAL | `core/domain_coverage.rs` tracks unexamined domains, not an asset-id page |
| add_company_scope, list_companies | COVERED | `core/project_scope.rs` |
| expand_digest | COVERED | `core/cold_digest.rs` |

File and shell tools that live in the embedded agent SDK rather than those three Go files are PARTIAL against `list`, `read`, `search`, `write`, and `run_shell_command` (`core/workspace_command.rs`), with `core/tool_bound.rs` as the owned bound.

## CyberStrike tool directory

COVERED or PARTIAL against existing tools:

| Tool file | Verdict | Where |
| --- | --- | --- |
| read, write, edit, multiedit, glob, grep, ls, lsp, apply_patch, bash, batch | PARTIAL | `list`, `read`, `search`, `write`, `run_shell_command`, `core/tool_bound.rs` |
| codesearch, webfetch, websearch | COVERED | `search`, `web_read`, `web_search` |
| scope-check | COVERED | `core/project_scope.rs`, asset scope on `core/assets.rs` |
| coverage-note | COVERED | `core/domain_coverage.rs` |
| methodology-status | PARTIAL | `core/domain_coverage.rs`, `core/campaign.rs` |
| vrt-check, vulnerability, triage-vulnerability, vuln-scope, intel, cve-lookup, enrich-vulnerability | PARTIAL | `core/findings.rs`, `core/intel.rs`, `core/wstg_route.rs` |
| generate-report | PARTIAL | `core/findings.rs` exports json and markdown |
| truncation | PARTIAL | `pageable_tool_output` and `spill_shell_output` in `core/application.rs` |
| memory | PARTIAL | campaign facts and `core/findings_rag.rs` (term rank, no vector store) |
| skill, task, todo, tool, tool-search, registry, lazy-registry | PARTIAL | `core/skill_library.rs`, `core/workflow.rs`, `core/progressive_skills.rs`, `core/harness.rs` |
| external-directory | PARTIAL | path parent helper only. Listing is `list` |
| cloud-record-asset, cloud-record-edge, cloud-record-exposure | PARTIAL | `core/assets.rs` records assets. No live cloud account dialer |

EXCLUDED, not built: access-probe, attack-script, crypto-probe, csrf-extract, ebpf, ensure-tools, error-probe, hackbrowser, hackbrowser-launcher, http-replay, identity-probe, inject-probe, oob, session-probe, vortex, web-action, web-update-credential, web-update-credential-claims, web-get-detail, web-get-page-state, web-get-request-detail, web-get-session-context, web-get-vuln-detail, web-get-vulnerabilities, web-write-function, web-write-object, web-write-object-value, web-write-role, webhook, containerhook, iachook, kubehook, linuxhook, llmhook, machook, winhook, question, propose-escalation, ci-audit, k8s-audit, cloud-audit, cloud-get-context, cipipe, report-format. Reasons: live probe, callback, credential write, browser session, hook, approval prompt, attack signature, or a copy-paste request reproduction template.

## Hosted pod page

| Claim | Verdict | Where |
| --- | --- | --- |
| Original GitHub | recorded dead | page says the repository is no longer available |
| Single agent, Deep, Plan-Execute, Supervisor | COVERED | `core/agent_mode.rs`, `core/workflow.rs` |
| Approvals and allow-lists that block a call | EXCLUDED | approval prompt. Egress allow-list is `core/egress_policy.rs` and does not add a dialog |
| Projects keep facts | COVERED | `core/campaign.rs` |
| Findings severity, lifecycle, dedupe, export, attack-chain replay | COVERED | `core/findings.rs`, `core/traffic_map.rs`. Export is json and markdown |
| Bounded pollable long calls | COVERED | `core/tool_job.rs` |
| Console-only human gate | EXCLUDED | UI panel and approval prompt |
| Listeners, external process tool servers, knowledge base, vision | recorded off on the pod | image facts are `core/image_facts.rs`. No vector knowledge base |

## Public recipe mirror (not the official third repo)

92 yaml recipe filenames, excluded as a live-attack pack. Not built: amass, angr, api-schema-analyzer, arjun, arp-scan, binwalk, bloodhound, checkov, checksec, clair, cloudmapper, dalfox, dirsearch, dnsenum, dnslog, dotdotpwn, enum4linux-ng, exec, execute-python-script, exiftool, falco, feroxbuster, ffuf, fierce, fofa_search, foremost, fscan, gau, gdb, ghidra, gobuster, graphql-scanner, hashcat, hashpump, http-framework-test, hydra, impacket, install-python-package, jaeles, john, jwt-analyzer, katana, kube-bench, kube-hunter, libc-database, lightx, linpeas, masscan, metasploit, msfvenom, nbtscan, netexec, nikto, nmap, nuclei, objdump, one-gadget, pacu, paramspider, prowler, pwninit, pwntools, quake_search, query-execution-result, radare2, responder, ropgadget, ropper, rpcclient, rustscan, scout-suite, shodan_search, smbmap, sqlmap, steghide, strings, subfinder, terrascan, trivy, virustotal_search, volatility3, wafw00f, waybackurls, wpscan, x8, xsser, xxd, zap, zoomeye_search, zsteg.

## Test logs

`rustc --edition 2021 --test core/activity_chain_model.rs`

```
running 4 tests
test tests::digest_matches_the_empty_and_abc_vectors ... ok
test tests::bearer_text_and_a_broken_link_are_reported ... ok
test tests::a_chain_verifies_until_a_row_changes ... ok
test tests::export_lists_each_row_and_a_full_chain_refuses_another ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

`rustc --edition 2021 --test core/feed_mark_model.rs`

```
running 2 tests
test tests::a_failed_first_page_and_a_blank_marker_are_refused_or_empty ... ok
test tests::a_usable_page_advances_and_a_failure_keeps_the_marker ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

`rustc --edition 2021 --test core/detection_plan_model.rs`

```
running 1 test
test tests::csv_jsonl_and_syslog_parse_and_a_bad_line_returns_nothing ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

`rustc --edition 2021 --test core/sealed_slot_model.rs`

```
running 1 test
test tests::public_view_omits_secret_and_sealed_bytes ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```
