# Loops findings — 2027-01-01

## Outside build link

Since cbb2433 (2026-11-29), the build scripts compile crate `rea_native` from an outside path, `$REA_CORE`, that isn't in this repo:

- `desktop.sh`: lines 5-7, 13-14, 41, 45, 59
- `package.sh`: lines 4-7, 13-14, 273
- `desktop.cmd`: lines 15-29, 62-189
- `package.cmd`: lines 172-180

`headless.sh` and `tools/build-units.sh` fall back to `core/rea_cabi_stub.rs`, and `docs/REA-CORE.md` describes the outside link. As a result, a fresh clone of GitHub alone doesn't build the same program as the released installers.

**Fix needed:** remove the outside link so RLLM builds entirely from its own `core/`.

## SurfaceLT branches

56 branches that existed only on SurfaceLT in `C:\Users\Public\RLLM` are now pushed as `surfacelt/*`, plus `surfacelt/stash-2025-12-06-61f10c9` (despite its name, the stash is actually from Dec 6, 2026).

Code missing from main:

- `surfacelt/LU-rllm_rea_reconstruct-2` 672dfdd (~2,341 lines, `core/evidence_bundle.rs`)
- `surfacelt/LU-rllm_integrate-1` 512be24 (~1,234 lines)
- `surfacelt/LU-rllm_linux-1` 8e36c9f (~360 lines)

Files on these branches that were never on main: `component_surface.rs`, `trace_reader.rs`, `tls_library.rs`, `breadth.rs`, `depth_chain.rs`, `library.rs`, `attempt_files.rs`.

## Unmerged origin branches with code missing from main

- `fix/document-attachments-default` 3e1499c (~200 lines): attach documents as files by default, plus a text toggle.
- `feature/private-task-link` cff3f27: `protected_link`, `task_controls`.
- `feature/linked-sessions` 1cbc178 (62 lines).
- `fix/rea-owned-device-defects` 665ee39 (14 lines in `rea_tool.rs`).

## Removed tests

On Dec 18, commits 76dfb7c, 26a069a and 0bf0b23 removed ~93K lines of in-repo tests and the test runner. Earlier, 2f20b78 on Nov 23 removed test modules. Consider restoring them.

## Answer-mode routing

The answer-mode routing gate is `core/answer_mode.rs` (`uses_rea`), wired from `core/harness.rs`. It's on main.

## Desktop sidebar on Ethan's PC

On Ethan's PC (build 2027010106 from 21aac5b), the desktop sidebar buttons (History, Workspace, Remote, App settings, Agent settings) don't respond. A separate PR addresses that.
