# CyberStrike / CyberStrikeAI claims & code inventory — 2026-12-13 (America/New_York)

Two different products share a similar name. Both appear on OrcaPod. RLLM tracks both.

| Product | Kind | Code | Hosted claims |
|---|---|---|---|
| **CyberStrike** | TypeScript/Bun monorepo, npm `@cyberstrike-io/cyberstrike`, AGPL-3.0 | https://github.com/CyberStrikeus/CyberStrike (clone: `bloat/refs/CyberStrike` @ 3687711) | https://www.orcarouter.ai/pod/cyberstrike · https://docs.cyberstrike.io · https://www.orcarouter.ai/blog/what-is-cyberstrike |
| **CyberStrikeAI** | Go + Eino/Pi web console | Upstream GitHub 404; local fork `bloat/refs/CyberStrikeAI` @ 03bdaa8; DeepWiki mirrors | https://www.orcarouter.ai/pod/cyberstrikeai (OrcaPod runs v1.7.24) |

**RLLM official references (this pass):**
1. https://github.com/markmini1234/ARTEX-Ultra — 1:1 tools+claimed functions
2. https://www.orcarouter.ai/pod/cyberstrikeai — CyberStrikeAI claimed functions
3. https://github.com/CyberStrikeus/CyberStrike — **code-level 1:1** for CyberStrike actual tools/functions (new)

Status key vs RLLM `origin/main` @ `3ca2846`: **P** present · **U** partial · **M** missing · **X** excluded-by-policy · **IP** in progress (lane running)

---

## A. Obtainability

### CyberStrike (npm / GitHub) — OBTAINABLE
- Public GitHub: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only; commercial license via contact@cyberstrike.io)
- npm: `npm i -g @cyberstrike-io/cyberstrike@latest` (v2.0.0 on registry at research time)
- Docs: https://docs.cyberstrike.io · Site: https://cyberstrike.io · Discord / X linked from README
- Install scripts: curl/iwr from cyberstrike.io; Homebrew/Scoop mentioned in README
- **Not paywalled for source.** OrcaPod is a paid *hosted worker* for the same harness, not the only way to get it.
- Cloned read-only to `/home/shawn/RLLM/bloat/refs/CyberStrike` (depth=1, HEAD `3687711a`). Repo is **real and complete** (~21k files, full monorepo: packages/cyberstrike, core, vortex, hackbrowser, aws/azure/gcp, rea, app, server, …). Not a stub.

### CyberStrikeAI (Go) — PARTIALLY OBTAINABLE
- Original `AIPentest/CyberStrikeAI` / `Ed1s0nZ/CyberStrikeAI` return **404**.
- OrcaPod FAQ: published Apache-2.0; original repo gone; OrcaPod hosts **1.7.24** behind paid Cyber plans ($1500/$2500 mo) after domain verification + AUP.
- Local mirror already at `bloat/refs/CyberStrikeAI` @ `03bdaa8` (Sycun lineage). Upstream-fork https://github.com/Sycun/CyberStrikeAI-upstream-fork exists publicly.
- DeepWiki still indexes architecture/tool YAML pages.
- OrcaPod disables on the hosted worker: built-in listeners, external tool servers that spawn processes, **knowledge base**, **vision**. Console/agents/projects/vuln tracking remain.

**No paid signup performed for this research.**

---

## B. CyberStrikeAI — CLAIMS inventory (marketing + README + OrcaPod + DeepWiki)

Sources: orcarouter.ai/pod/cyberstrikeai; `bloat/refs/CyberStrikeAI/README.md` (+ CN); DeepWiki AIPentest/Ed1s0nZ pages.

### Agent modes / orchestration
| Claim | RLLM | Notes |
|---|---|---|
| Single-agent mode | P | Default agent loop |
| Deep mode | P | Merged `1a0e8a6` / `3ca2846` |
| Plan-Execute mode | P | same |
| Supervisor + sub-agents | P | same |
| Interrupt-and-continue / mid-run steer | M/IP | Priority; lane planned |
| Graph / visual workflows (agents+tools+conditions+approvals) | M | |
| 12+ predefined security-testing roles | M | Role prompts + tool policies |
| Reasoning effort / gear control | U | Provider thinking toggles exist; not CSAI-shaped |

### HITL / governance
| Claim | RLLM | Notes |
|---|---|---|
| Approvals before tool runs (console) | P | approval_rules |
| Tool allowlists | U | |
| Runtime risk / output / timeout guards | P | risk_guard + verdict log `26d1d97` |
| RBAC multi-user | X | Multi-tenant product surface; not in scope |
| Operation audit + token monitoring | U | |
| Bounded tool workers + `execution_id` poll/cancel | M | |
| Output spill to disk / context caps | U | Truncation exists; not CSAI spill model |
| Circuit breakers per MCP server | U/M | |

### Projects / findings / attack chains
| Claim | RLLM | Notes |
|---|---|---|
| Projects keep facts across sessions | U | project_store |
| Vulnerability records w/ severity + lifecycle + dedupe + export | P | findings lifecycle `dd4504a` |
| Attack-chain graph + step replay | P | Evidence-only replay `dd4504a` (never re-runs exploits) |
| Deep-assessment graphs (attack surface / explore / intent queue / receipts) | M/IP | |
| Word/Markdown report export | M | |

### Knowledge / RAG / vision
| Claim | RLLM | Notes |
|---|---|---|
| Knowledge base RAG (rewrite, vector, rerank) | M/IP | |
| Vision model for screenshots/captchas | M | |
| Agent Skills progressive load | U | skill_library |

### MCP / tools
| Claim | RLLM | Notes |
|---|---|---|
| MCP HTTP/stdio/SSE + federation + dynamic discovery | U | MCP client present |
| 90–100+ YAML security tool recipes | X | Offensive recipes (nmap/sqlmap/metasploit/hydra/…); inventory only — do not port live-exploit recipes |
| Custom tool extensions | M | |
| Batch / cron task queues | U | routines |

### Excluded-by-policy (inventory only)
| Claim | RLLM |
|---|---|
| WebShell management | X |
| C2 / beacons / payloads / msfvenom | X |
| Live exploitation recipe packs (metasploit, sqlmap active exploit, hydra, responder, …) | X |

### OrcaPod-only notes (CyberStrikeAI)
- Isolated cloud worker; models from plan; verified domain + Security Research AUP required
- Cyber models require business verification
- Not the same product as CyberStrike (npm)

---

## C. CyberStrike (GitHub) — ACTUAL code inventory (1:1)

HEAD: `3687711a` · License: AGPL-3.0-only · Package: `packages/cyberstrike` (+ vortex, hackbrowser, aws/azure/gcp, rea, app, …)

### Agents (code + prompts)
| Agent / role | Path / evidence | RLLM |
|---|---|---|
| `cyberstrike` primary (recon/exploit/report) | `packages/cyberstrike/src/agent/agent.ts`, `prompt/cyberstrike.txt` | M |
| `general` | `prompt/general.txt` | U (generic assistant) |
| `explore` read-only recon | `prompt/explore.txt` | U |
| `wstg-agent` OWASP WSTG orchestrator | prompts + `server/routes/session.ts` / methodology routes | M |
| Specialist vuln agents (14): authn, authz, business-logic, file-attacks, idor, injection, llm, mass-assignment, misconfig, ssrf, web-authentication, web-authorization, web-input-validation, web-session-mgmt | `agent/prompt/vuln/*` | M |
| Support: triage, compaction, title, normalize-request, summary | `agent.ts` names | M |
| Parallel testers on intercepted traffic (claimed 8) | session/methodology pipeline | M |
| CyberStrike Pro agents (cloud AD/Kerberos/mobile/Frida) | README Pro upsell | M / partial Pro |

### Builtin tools — `Tool.define` count **87** under `packages/cyberstrike/src/tool`

**Harness / FS / editor (often overlap with coding agents):**
`bash`, `read`, `write`, `edit`, `multiedit`, `apply_patch`, `glob`, `grep`, `list`, `lsp`, `codesearch`, `webfetch`, `websearch`, `question`, `todowrite`, `todoread`, `skill`, `task`, `batch`, `tool_search`, `load_tools`, `unload_tools`, `list_loaded_tools`, `ensure_tools`, `invalid`, `memory_search`, `memory_write`, `memory_read`, `memory_context`

**Web assessment / HackBrowser / session model:**
`hackbrowser`, `web_action`, `web_get_detail`, `web_get_page_state`, `web_get_request_detail`, `web_get_session_context`, `web_get_vuln_detail`, `web_get_vulnerabilities`, `web_update_credential`, `web_update_credential_claims`, `web_write_function`, `web_write_object`, `web_write_object_value`, `web_write_role`, `http_replay`, `http_replay_raw`, `csrf_extract`, `access_probe`, `identity_probe`, `inject_probe`, `session_probe`, `login_probe`, `error_probe`, `crypto_probe`, `graphql_introspect`, `http_smuggling`, `iis_tilde`

**Findings / evidence / methodology:**
`report_vulnerability`, `triage_vulnerability`, `enrich_vulnerability`, `update_vrt_check`, `generate_report`, `record_coverage_note`, `get_coverage_notes`, `methodology_status`, `scope_check`, `oob_generate`, `oob_check`, `propose_escalation`, `add_intel`, `cve_lookup`

**Cloud / k8s / CI / hooks (many Pro-flavored):**
`cloud_audit`, `cloud_get_context`, `cloud_record_asset`, `cloud_record_edge`, `cloud_record_exposure`, `k8s_audit`, `ci_audit`, `cipipe`, `containerhook`, `kubehook`, `iachook`, `linuxhook`, `machook`, `winhook`, `llmhook`, `ebpf`, `attack_script`

**RLLM marking (summary):** generic FS/shell/websearch tools ≈ **P/U**; HackBrowser/Vortex pipeline, 3-gate confirmation, WSTG specialists, OOB canaries, cloud/k8s hooks, vulnerability report schema ≈ **M**; live exploit helpers (`attack_script`, ensure_tools installers for sqlmap/commix/…) ≈ **X** for active exploitation — keep evidence/recon shapes only.

### ensure_tools install map (external binaries it will install on request)
nmap, nuclei, ffuf, httpx, subfinder, amass, waybackurls, gau, hakrawler, katana, dalfox, sqlmap, nikto, wpscan, gospider, arjun, paramspider, commix, ssrfmap, nosqlmap, crlfuzz, git-dumper — **X** as auto-install offensive toolchain; recon-only equivalents may be **M** if owned-network scoped.

### Skills library (on disk)
- **40** skill category dirs under `.cyberstrike/skill/`
- **7751** skill files (README claims 7,600+)
- Categories include: WEB, recon-methodology, attack-* (ssrf, jwt, idor, …), mitre_attack*, CIS_benchmarks, NIST, aws/azure/gcp/linux/windows/macos/k8s postexploit, ad-security, kerberos-attacks, llm-security, cicd-attacks, ebpf-attacks, …
- Post-exploit / AD / kerberos skill packs → treat content as **X** for live use; methodology structure as **M** to study for safe skill_library shapes.

### Engines / packages (not just tools)
| Component | Path | Claim / role | RLLM |
|---|---|---|---|
| HackBrowser | `packages/hackbrowser` | Autonomous crawl + HTTP capture; multi-account; feeds agents | M |
| Vortex | `packages/vortex` | HTTP traffic engine, DSL rules, canary verification, baseline rule packs | M |
| 3-gate finding protocol | README + docs | baseline → attack → response diff; discard unproven | M (related: evidence-only replay is P) |
| Bolt remote tool runners | README | Ed25519-paired remote servers / Docker toolkits | M |
| MCP ecosystem (external) | README | hackbrowser-mcp 39, cloud-audit-mcp 38, github-security-mcp 39, cve-mcp 23, osint-mcp-server 37 | U/M |
| Web UI | `packages/app`, `cyberstrike web` | Browser UI; app.cyberstrike.io static frontend | U (RLLM has own UI) |
| Cloud domains | `packages/aws`, `azure`, `gcp` | HANDS free-tier assessment tooling | M |
| RE / REA bundle | `packages/re`, `packages/rea` | Reverse-engineering domain (REA agents) | REA-side / out of RLLM gap scope unless Bob says otherwise |
| 150+ LLM providers | `packages/llm` | OpenAI-compat + Copilot + Bedrock + … | U (RLLM providers differ) |
| Slack / desktop / containers | packages/* | Integrations | M/X as needed |

### Marketing claims vs code (CyberStrike)
| Claim (OrcaPod/README/docs) | In code? | RLLM |
|---|---|---|
| 7,600+ methodology skills | Yes (~7751 files) | M |
| 3-gate evidence protocol | Yes (product claim + Vortex canary) | M |
| 100+ security tools | Yes (ensure_tools + MCP + hooks) | mix M/X |
| 15+ specialized agents | Yes (primary + wstg + 14 vuln + support) | M |
| 65+ deterministic WSTG scripts | Claimed in docs.cyberstrike.io | M (verify scripts in tree next pass) |
| OWASP WSTG orchestration | Yes | M |
| Findings w/ severity, PoC requests, CWE, remediation | Yes (`report_vulnerability` et al.) | U/P (lifecycle P; PoC/CWE schema M) |
| npm one-command install | Yes | n/a |

---

## D. CyberStrikeAI YAML recipes (local fork) — 90 tool YAMLs

Under `bloat/refs/CyberStrikeAI/tools/` (count 90 excluding READMEs). **Default class X** for offensive/post-exploit; recon/analysis may be reconsidered case-by-case:

amass, angr, api-schema-analyzer, arjun, arp-scan, binwalk, bloodhound, checkov, checksec, clair, cloudmapper, dalfox, dirsearch, dnsenum, dnslog, dotdotpwn, enum4linux-ng, exec, execute-python-script, exiftool, falco, feroxbuster, ffuf, fierce, fofa_search, foremost, fscan, gau, gdb, ghidra, gobuster, graphql-scanner, hashcat, hashpump, http-framework-test, hydra, impacket, install-python-package, jaeles, john, jwt-analyzer, katana, kube-bench, kube-hunter, libc-database, lightx, linpeas, masscan, metasploit, msfvenom, nbtscan, netexec, nikto, nmap, nuclei, objdump, one-gadget, pacu, paramspider, prowler, pwninit, pwntools, quake_search, query-execution-result, radare2, responder, ropgadget, ropper, rpcclient, rustscan, scout-suite, shodan_search, smbmap, sqlmap, steghide, strings, subfinder, terrascan, trivy, virustotal_search, volatility3, wafw00f, waybackurls, wpscan, x8, xsser, xxd, zap, zoomeye_search, zsteg

---

## E. What is new to build into RLLM (priority after current P items)

Already present on main (from recent gap merges): campaign journal, risk_guard+verdict log, findings lifecycle, evidence-only attack-chain replay, owned-network asset inventory, Deep/Plan-Execute/Supervisor modes.

**Highest-value CyberStrike *harness* gaps (safe / structural):**
1. Interrupt-and-steer mid-run (also CSAI claim) — IP
2. Deep-assessment / explore graphs — IP
3. RAG over findings / project knowledge — IP
4. Evidence-gated 3-gate confirmation protocol (baseline/attack/diff) without live exploit autopilot
5. WSTG-style specialist routing + parallel traffic testers (owned targets only)
6. HackBrowser-equivalent crawl→traffic→agent bridge (or thinner HTTP session map)
7. Vortex-like traffic rule/canary engine (defensive/owned-scope)
8. Finding export schema: PoC request, CWE, remediation steps
9. Skills on-demand progressive load at CyberStrike scale (structure, not postexploit packs)
10. MCP pack wiring for CVE/OSINT/cloud-audit style servers (read-only intel first)

**Keep excluded:** WebShell, C2, msfvenom/metasploit recipes, credential spraying (hydra), responder, bloodhound live attack paths, auto-install offensive toolchains.

---

## F. Source URL index
- https://www.orcarouter.ai/pod/cyberstrikeai
- https://www.orcarouter.ai/pod/cyberstrike
- https://www.orcarouter.ai/blog/what-is-cyberstrike
- https://www.orcarouter.ai/pod
- https://github.com/CyberStrikeus/CyberStrike
- https://www.npmjs.com/package/@cyberstrike-io/cyberstrike
- https://docs.cyberstrike.io
- https://cyberstrike.io / https://app.cyberstrike.io
- https://deepwiki.com/AIPentest/CyberStrikeAI
- https://deepwiki.com/Ed1s0nZ/CyberStrikeAI (tool config / attack-chain pages)
- https://github.com/Sycun/CyberStrikeAI-upstream-fork
- Local: `/home/shawn/RLLM/bloat/refs/CyberStrike`, `/home/shawn/RLLM/bloat/refs/CyberStrikeAI`

---

## G. Build-lane hard rules (Bob — inherit on every CyberStrike/ARTEX gap build)

When turning this inventory into RLLM build items / lanes:

1. **Follow ALL R-rules + the ceiling check.** Every lane prompt and audit must carry the full R-rules; fail on any R-rule violation. Run the ceiling check before claiming SOTA or "done."
2. **NO default permission gates.** New features must not inject approval prompts and must not default any permission to "ask." RLLM core tools (including anything REA-shaped) must respect RLLM's own permission settings/mode. Never set "ask for everything." A past regression made REA prompt for everything so RLLM on YOLO still asked questions — defeating YOLO. Do not repeat it. **Every gate must honor the configured mode: YOLO = zero prompts.**
3. **Rust white-room only for real gaps.** Build in Rust where possible, white-room novel code, **only** for features CyberStrike / ARTEX-Ultra have that RLLM lacks. Do not port AGPL/CyberStrike source; do not copy recipes; invent equivalent behavior under RLLM's architecture and policy exclusions (WebShell/C2/live-exploit packs stay X).
