# RLLM Remote Control (Protocol v2)

RLLM Remote Control lets any RLLM device (Android, Linux desktop, or Windows desktop) control **100% of an RLLM host** through typed protocol-v2 commands, delta-compressed redacted state snapshots, and native phone-first controller screens.

Every action the RLLM core dispatches (all module `handles()` entries, `match action` arms, and prefix families) is covered by a build-enforced test gate (`core/remote/coverage_tests.rs`). Adding a new RLLM capability without remote control fails the build.

## 1. Hosts and Controllers

- **Hosts:** Linux desktop window, Windows desktop window, or headless `--linked` / `--stdio` instances. Android cannot host.
- **Controllers:** Android app, Linux desktop, and Windows desktop — all running the same shared Rust core (`core/remote_controller.rs`, `core/remote_api.rs`, `core/remote/*.rs`) and native layout renderer.
- **No browser UI (R6):** All host and controller screens are rendered natively without HTML/CSS/JS or third-party engines.

## 2. Pairing and Access

1. On the host, open **Remote → Share this desktop** and start sharing over a private Tailscale IPv4, private LAN IPv4, or both (TCP port `38471`, path `/rllm/tasks/v1`).
2. Pair devices in **Paired devices** (up to 16 named devices, each with an independent 256-bit key):
   - **Per-device scopes:** `read`, `approve`, `operate`, `configure`, or `admin`.
   - **Optional custom area allow-list:** restrict a device to specific areas (for example `chats,turns,approvals`) or leave blank for all areas permitted by its scope.
   - **QR code and `rllm://pair` links:** the host renders a native QR code encoded in pure Rust (`core/qr.rs`) alongside a copyable `rllm://pair?host=...&key=...&name=...` link (and backward-compatible `ip@code` format).
   - Android controllers scan the QR code using the camera (decoded in pure Rust via `core/qr.rs` / `qr_decode`) or open an `rllm://pair` link directly; desktop controllers paste the `rllm://pair` link or `ip@code`.
   - Paired device scopes and area lists can be edited or revoked individually at any time; revoking a device immediately terminates its active sessions. Stopping sharing invalidates the shared key and every paired device.
3. **Device unlock (Android):** Before opening a remote host on Android, the controller requires device screen-lock or biometric confirmation (`KeyguardManager`), configurable per device.

## 3. Native Controller Screens

- **Hosts (Home dashboard):** Lists all paired hosts with live status badges (`Online`, `Busy`, `Needs you`, `Finished`, `Locked`, `Offline`, `Reconnecting`), search, and **All / Needs you / Finished** filters, with automatic session reconnect.
- **Chat (Conversation):** Live streamed assistant replies (published from the host at up to 4 Hz on `model_progress`), active tool and subagent status bar with **Pause / Resume / Stop**, inline **Approval cards** (**Allow once**, **Allow for conversation**, **Always allow**, **Allow matching rule**, **Deny**, and **Deny with instructions**), message branching, per-conversation quick pickers (model, agent, permissions), `/goal` and `/loop` forms, chunked file attachments, mid-turn guidance, and Android speech dictation.
- **Settings (All 12 Areas):** Dedicated native screens driven by the host's live typed catalog and redacted snapshot:
  1. **Chats** — history, trash, delete/restore/purge, branches, conversation import/export, compact, regenerate, retry, inquiry.
  2. **Turns** — send with attachments, cancel, pause/resume/guide, compose, task dialog, hosted runs.
  3. **Approvals** — all approval scopes, deny with instructions, approval rules, permission modes, per-profile permissions.
  4. **Connections** — LLM profiles, protocols, generation controls, routing defaults, model metadata, OAuth (including device flow codes surfaced remotely), connection test/import, AICore.
  5. **Agents** — agent profiles, model lists, skills, built-in skills, instructions, tools, answer and agent modes.
  6. **Harness** — rules, decisions, pools, memory review, project Goal/Loop/Verify, conflicts, verification, scripts, refinement, reconstruction, self-build commit review.
  7. **Services** — gateway, A2A toggle, service connections, MCP clients/tools/streams/history/images, web search, server monitor, traffic map, cloud storage, remote saves.
  8. **Workspace** — workspaces, file browser/reader/editor, WebDAV drives, phone files, project export/import/transfers, archives, artifacts, downloadable host files, jobs, APK installs.
  9. **Devices** — host sharing, paired devices, scopes, phone access, phone pairing, device elevation (host-only sharing administration requires `admin` scope).
  10. **Investigation** — records, claims, experiments, graph traversal, legacy records, preferences.
  11. **Media** — voice settings and sessions, media playback/recording controls, wallpapers, captures, app observation and usage.
  12. **System** — appearance and themes, resource/performance budgets, auto-updates, capabilities, configuration export, diagnostics and observability.
- **Files:** Native workspace browser, reader, editor, chunked controller-to-host uploads (up to 20 MiB in 64 KiB chunks), and chunked downloads of host-offered exports, artifacts, and files.
- **Activity:** Host audit log (`remote_audit`, bounded to 500 entries) recording timestamp, device, scope, command, and outcome.

## 4. Notifications

- **Needs you** (`remote_needs_you`, high importance) fires when a host awaits approval or input.
- **Finished** (`remote_finished`, default importance) fires when a running host task completes.
- Both channels use `Notification.VISIBILITY_PRIVATE` with a redacted lock-screen public notification ("RLLM remote update · Unlock device to view") so prompts, commands, and workspace data never appear on a locked screen. A lightweight background watch in `TurnService` keeps alerts working while RLLM is backgrounded.

## 5. Security Model

- **Authenticated encryption:** Every packet is sealed with RLLM's 256-bit AEAD (`core/state_crypto.rs`).
- **Ephemeral session keys:** `hello` performs a challenge-response handshake (`client_challenge` + `server_challenge` + `session_id`) deriving an ephemeral 256-bit session key via HMAC-SHA256 (`task_link::derive_session_key`), with 12-hour absolute TTL, 2-hour idle timeout, and strict monotonic `seq` counters.
- **Replay and clock-skew protection:** Every request carries a random nonce (tracked in a 4,096-entry ring) and Unix timestamp (rejected outside ±120 s skew).
- **Write-only secrets:** Snapshots and catalogs never include raw state or saved secrets; secrets are stripped recursively (`remote_api::redact`) and reported only as `<key>_set: bool`. Blank secret inputs preserve the saved host value.
- **Host execution authority:** Every remote command is schema-validated (`remote_api::validate`), scope- and area-checked, and executed through the host's own dispatcher (`advance_inner`). Downloads are restricted strictly to host files explicitly offered in the workspace snapshot's `downloads` list.
- **Legacy compatibility (R21):** Legacy linked commands (`status`, `send`, `new`, `open`, `approve`, `reject`, `pause`, `resume`, `cancel`, `settings`) remain supported and now honor per-device scopes.
- **Network boundary:** Bind only to private LAN or overlay (Tailscale) IPv4 addresses; never expose TCP 38471 to the public internet.

## 6. R1 / R15 Platform Glue Record

All protocol v2 logic, state projection, command validation, native UI layout, cryptography, and QR encoding/decoding (including Reed-Solomon error correction and camera-frame finder alignment) are implemented in pure Rust with zero third-party dependencies.

Minimal Android Java boundary shims (no NDK/Rust OS API exists):

| File | OS Contract | Rust Approach Evaluated | Behavior Preserved | Migration Condition |
|---|---|---|---|---|
| `platform/com/local/client/Activity.java` (`remote_unlock`) | `KeyguardManager.createConfirmDeviceCredentialIntent` | No NDK API exposes Android keyguard/biometric credential confirmation | Device screen-lock/biometric gate before accessing linked hosts | Migrate to Rust if Android NDK adds a native biometric/keyguard C API |
| `platform/com/local/client/Activity.java` (`startRemoteQrCapture`) | `CameraManager` / `ImageReader` Y-plane capture | NDK `ACameraManager` still requires Java Activity `CAMERA` runtime permission and surface lifecycle; all QR decoding runs in Rust `core/qr.rs` via `qr_decode` | Raw grayscale frame acquisition for QR pairing | Migrate camera capture to NDK `libcamera2ndk` once permission/lifecycle glue is unified |
| `platform/com/local/client/Activity.java` (`kind == "qr"` view) | `android.view.View` `Canvas.drawRect` | Android modal UI renders natively via `View` hierarchy; Rust encodes the module matrix in `core/qr.rs` | Crisp native QR rendering inside Android modals | Migrate if Android UI moves to a pure Rust surface renderer |
| `platform/com/local/client/Activity.java` (`remote_dictate`, `rc_file_pick`, `remote_download_ready`) | `RecognizerIntent`, SAF `ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT` | Android SAF scoped-storage document pickers and OS speech recognition have no NDK API | File upload/download selection and dictation text input | Migrate if Android exposes NDK SAF/speech APIs |
| `platform/com/local/client/TurnService.java` (`postRemoteAlert`, `startRemoteWatch`) | `NotificationManager` channels + `VISIBILITY_PRIVATE` + foreground service scheduler | No NDK API exists for `NotificationChannel` or lock-screen redaction; transition logic lives in `core/remote_controller.rs` | Lock-screen-redacted "Needs you" / "Finished" alerts and background polling | Migrate if Android NDK adds native notification APIs |

## 7. R19 Displaced Code Retention

The earlier v1 host-UI mirror (`ui`/`action` commands and `remote_ui` forwarding from commit `175c899`) has been replaced by protocol v2 and preserved in `review/` (`review/REMOTE_MIRROR_V1_RETENTION.md`, `review/remote_mirror_v1_linked_session.rs`, `review/remote_mirror_v1_task_link.rs`) under R19 retention rules pending explicit maintainer approval before any permanent deletion.

## 8. Verification Record

Verified on Linux x86-64 against `core/rea_cabi_stub.rs` and Android SDK API 35:

- **Full Rust test suite (`rustc --test core/desktop.rs`):** 109/109 passed (`0 failed`), including:
  - Coverage gate (`every_core_action_is_remotely_controllable`): **0 missing actions** and **0 missing families** across all 432+ core actions and 56 action families (273 typed commands across 12 areas).
  - Controller shortcut gate (`controller_shortcuts_reference_real_commands`): every shortcut in `core/remote_controller.rs` resolves to a registered command.
  - Redaction & schema gates (`snapshot_and_catalog_never_carry_secrets`, `every_choice_parameter_offers_options_on_a_fresh_host`, `every_screen_renders_on_a_fresh_host`, `command_ids_are_unique_and_namespaced`).
  - Per-area execution & scope tests across all 12 areas (`chats`, `turns`, `approvals`, `devices`, `connections`, `agents`, `harness`, `investigation`, `media`, `services`, `workspace`, `system`).
  - Pure-Rust QR codec tests (`qr_tests`: 2/2 passed, including multi-version rotations, grayscale camera frame localization, and 8-byte Berlekamp-Massey/Forney Reed-Solomon error correction).
  - Real TCP loopback end-to-end test (`task_host::e2e_tests::loopback_handshake_catalog_snapshot_invoke_stream_transfers_scopes_and_audit`): challenge-derived ephemeral session key, parted catalog & delta snapshots, live command execution, long-poll streaming progress, 70 KiB chunked upload, scope and custom-area denials, host audit log, and HTTP 401 replay refusal.
- **Desktop binary self-test (`--check`):** 31/31 checks passed.
- **Android library staticlib check (`rustc --crate-type staticlib --emit=metadata core/lib.rs`):** passed.
- **Android manifest, resources & Java compile (`aapt2` + `javac --release 8` against `android-35/android.jar`):** passed with 0 errors.
- **R Rules source check (`tools/rules.rs` against `origin/main`):** `Browser UI source check passed`; R1/R15 review items for `Activity.java` and `TurnService.java` documented in §6.

**Unavailable on this host (not claimed as tested):**
- Full signed Android APK packaging and on-device execution (camera autofocus/lighting, physical KeyguardManager/biometric prompt, background `TurnService` Doze behavior, AiCore runtime).
- Linking against the external proprietary REA core crate (stubbed via `core/rea_cabi_stub.rs`).
- Windows desktop (MSVC/GDI) and Linux/Android ARM64 native execution.

