# The REA core

RLLM is built around its embedded native Rust REA core (`rea_core/`). Both
`$HOME/REA` (the standalone REA MCP server) and `$HOME/RLLM` (the
RLLM application) are parallel builds of the same native Rust REA engine —
RLLM does not require an external REA executable or MCP server to run.

## Embedded in-process core

The REA core lives in-repo at `rea_core/` (synchronized 1:1 with `$HOME/REA/core/`
via `tools/sync-rea-core.sh`) and is compiled directly into RLLM as the crate
`rea_native`, answering JSON-RPC in-process over `rea_native::exchange(root, line)`.
`core/rea_tool.rs` is the gateway, and `core/harness.rs` exposes REA seamlessly
to agents alongside ARTEX exploration (`campaign`, `explore_*`, `exploration_*`),
unified discovery (`resolve`), and the persistent workshop bridge (`workshop_bridge`,
`runtime_loop`).

    rustc --edition=2021 --crate-name rea_native --crate-type rlib rea_core/service.rs -o librea_native.rlib
    rustc ... --extern rea_native=librea_native.rlib core/desktop.rs -o RLLM-Desktop

`desktop.sh`, `desktop.cmd`, `headless.sh`, `package.sh`, `package.cmd`, and
`tools/build-units.sh` all default `REA_CORE` to the embedded `rea_core/service.rs`
(honoring an explicit `REA_CORE` override when set) and refuse to silently fall
back to `core/rea_cabi_stub.rs`.

## The catalogue is a hybrid

`action discover`, `action catalog`, and `action list` expose the embedded
REA core's full toolset (450+ native Rust tools, including binary/ELF/PE/Mach-O/DEX/APK/JVM/CIL/WASM/i64
analysis, x86-64/AArch64/RISC-V/MIPS lifting & emulation, symbolic solving,
program graphs, USB driver synthesis, LAN/IoT protocol study & mapping, ARTEX
exploration, and the Layer 1 workshop) merged with RLLM's owned tools. Any
built-in tool that shadows a same-named core tool is reported in
`rllm_shadowed_core_tools`.

## Optional remote MCP offload (extra compute / Android)

RLLM desktop and headless run the complete REA core locally with zero external
server required. When extra compute is needed — or on Android when offloading
heavy desktop-class host tasks — `action offload_configure` (or `RLLM_REA_MCP_URL`)
can point at a remote REA MCP server. HTTPS offload uses Windows Schannel on
Windows and the in-process TLS client (`core/tls_client.rs`) on Linux and Android.
A bearer token is never sent over plaintext HTTP.
