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
