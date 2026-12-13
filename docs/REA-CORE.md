# The REA core

RLLM reaches its own REA core in-process. There is no external REA executable: the
core is linked into the binary as the crate `rea_native` and answers JSON-RPC
over `rea_native::exchange(root, line)`. `core/rea_tool.rs` is the gateway.

## Where the core comes from

The core is built from the REA tree and is not part of this repository:

    rustc --edition=2021 --crate-name rea_native --crate-type rlib "$REA_CORE" -o librea_native.rlib
    rustc ... --extern rea_native=librea_native.rlib core/console.rs -o RLLM

`desktop.sh`, `desktop.cmd` and `package.sh` build it from `$REA_CORE`.
`headless.sh` and `tools/build-units.sh` do the same when `$REA_CORE` is set.

## When the core is not linked

`core/rea_native_stub.rs` builds as `rea_native` and answers every request with a
JSON-RPC error that says no core is linked. The build scripts link it only when
`$REA_CORE` is absent. The product then reports the REA capability as unavailable:
`configured()` probes the core and returns false, so the `rea` tool is not advertised.

## The catalogue is a hybrid

`action catalog` and `action list` return the core's own tools with RLLM's built-in
tools merged over them. A built-in tool that replaces a same-named core tool is
recorded in `rllm_shadowed_core_tools` on the catalogue object, so the override is
visible rather than silent.

## Offload

`action offload_configure` points at an MCP server for work the local core cannot
finish. HTTPS offload is available on every platform: Windows uses the operating
system's TLS stack and every other host uses the in-process TLS client in
`core/tls_client.rs`. A bearer token is never sent over plaintext http.
