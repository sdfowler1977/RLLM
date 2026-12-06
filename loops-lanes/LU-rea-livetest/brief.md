REA MCP SERVER LIVE TEST: call every tool family on the bodhi server from this laptop and find real defects

Lane folder (your working directory): C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest. This is a TEST lane: do not edit any source tree. REA source for reading only: C:\Users\sdfow\AppData\Local\Cursor\AgentStores\cursor_agent_stores\u406651632\files\cursor-rea (master 04417d5; deploy branch LU-rea_deploy-1 and Linux build branch LU-rea_linuxbuild-1 head 7edc1ba).

Server: REA 6.10.1 runs on bodhi as streamable HTTP MCP at http://192.168.5.235:18757/mcp (LAN) and http://100.76.22.36:18757/mcp (Tailscale); both need header Authorization: Bearer <token>, token in token.txt in this lane folder. Never print the token into final.txt. 269 tools, protocol 2025-11-25. Files on bodhi are what the server can inspect (for example /bin/ls, /usr/lib/x86_64-linux-gnu/libc.so.6, /usr/bin/python3 as a sample binary to inspect only, any .so, .deb, .apk or .zip under /home/shawn/Downloads). The server cannot read laptop files unless a tool accepts uploaded bytes; check whether any tool does and test it.


TARGET BOB NAMED (2026-12-05 2:45 PM): his Samsung TV is powered on and on the home LAN right now. As part of this test, from bodhi (where REA runs and which is on the same LAN), discover the TV and point REA at it:
- Find the TV's IP. On bodhi, enumerate the LAN (the server's own tools if it has a network/scan family; otherwise read what you can, e.g. the ARP table via REA if exposed). Samsung TVs usually answer on 8001/8002 (Samsung Smart TV WebSocket REST, /api/v2/), 7676, 9197 (DIAL/UPnP), 8080, and respond to SSDP on 1900. Confirm the IP is a Samsung device (MAC OUI, the /api/v2/ device JSON if reachable).
- Then exercise every REA tool family that can act on a live network host or a remote service against that TV IP: discovery, port/service inspection, protocol or endpoint probing, any fetch/capture tool. For each, record the arguments, the raw result, whether it is truthful, and the error shape on bad input. This is the real-world exercise of REA's network-facing tools.
- Do NOT attempt to log in, pair, send key presses, change settings, or exploit the TV. Read-only discovery and inspection only. If REA has no network-facing tool family at all, that itself is a finding: record which families exist and that live-host inspection is not covered, and include it in the verdict.
Treat problems found here as REA defects with the same four-option SOTA format as the rest of the brief.

Do:
1. initialize, tools/list (save the full list to data\tools.json), resources/list, prompts/list, ping, and an unknown method. Check the MCP session handling (Mcp-Session-Id), the error codes, and that a request without the token is refused with 401.
2. Group the 269 tools into families by name and description. For EVERY family, call at least two tools with real inputs on bodhi files and one with a bad input (missing argument, wrong type, nonexistent path, huge or hostile value). Record per call: the arguments, the time, whether the result is truthful (cross-check against what you can know independently, such as ELF headers you can reason about, or file sizes), and the error shape. Keep raw responses in data\.
3. Also call it the way RLLM will: find the laptop's working RLLM desktop exe (search C:\Users\Public\RLLM\loops-lanes\LU-rllm-buildpath-wt\output and C:\Users\Public\RLLM\output for RLLM-Desktop*.exe; COPY it into data\ first because another lane is rebuilding that worktree) and use RLLM's MCP client (read its docs and source under C:\Users\Public\RLLM for how an external MCP server with a bearer token is configured, headless if possible) to list and call a few REA tools through RLLM. If RLLM cannot connect to a remote HTTP MCP server with a bearer token, that is an RLLM defect: record it.
4. Known lead: inspect_elf_notes reports the GNU note type 5 (NT_GNU_PROPERTY_TYPE_0) but does not decode it. Confirm it and look for similar undecoded or truthless output elsewhere.
5. For each real defect: give the file and line in REA source (or RLLM source for client defects), the evidence, the severity, and four distinct fix options from a SOTA ceiling check against dated primary sources and other public implementations (for example the ELF gABI and the Linux and binutils readelf note decoding, and the MCP spec 2025-11-25). Options must not add gates, caps, consent prompts or reward edits.
6. Write final.txt in this lane folder: line 1 is 'VERDICT: Ready' or 'VERDICT: Not Ready'; then the family coverage table (family, tools called, pass or fail), the defects with options, and what you could not test and why. Use absolute paths.
Use PowerShell Invoke-WebRequest or curl.exe for HTTP. Streamable HTTP responses may be SSE (text/event-stream); parse the data: lines.
RULES (read C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest\r-rules.md in full first; expected SHA256 BB1FF535FAE453E8CB8D06E844B026D6B105E2391DEBD0ABFE9C36CAAEDBB584; never copy it into the worktree)
- Work only in this worktree and this lane folder. Never touch master or main, never fast-forward, reset, checkout, merge, stash or clean any other tree. No push, no upstream, no release. The orchestrator publishes after an independent audit.
- Commit as Shawn Fowler <sdfowler1977@gmail.com> with git -c user.name='Shawn Fowler' -c user.email='sdfowler1977@gmail.com'. Never write git config. No trailers, no emoji, no -x on cherry-pick. Plain commit messages.
- No Python anywhere, including scratch and proof. Native Rust or the existing PowerShell and shell build scripts only.
- No notes files, version labels or outside branding (ARTEX, FBI, Codex, SOTA) in the tree. No new file named *native*.rs or recursive.rs.
- Never write, rename or delete rea_owned.rs, inspect_owned_software or sota3_*. No yara_native_engine, no vendored yara. Do not install rea-agents 7.0.0.
- Add no gate or cap: no ownership, confirmed, receipt, manufacturer, legality or per-tool consent gate, no extra review dialog beyond refinement_review, no round, depth, read, worker or width cap. Consent is at the action level. Do not change any reward: reward_line, the core/rrsi.rs reward and the core/improvement.rs reward stay as the fixes left them. POLICY_PATHS may only grow.
- Only safety and quality tests. No test that locks code against change.
- Do not touch any phone, adb, Flip7, MedGemma model, or install any APK. Building an APK is fine.
- Context economy: your context is limited. Read big files in line ranges, keep command output short, redirect long output to files under the lane folder's data\ directory, and keep a running progress.txt in the lane folder (what is done, what is next, commit SHAs) so a fresh session can resume from it. If progress.txt already exists when you start, resume from it instead of redoing work.
- When the right fix for a bug is not obvious, check dated primary sources and other public implementations first, then fix.



