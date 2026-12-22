## Question process

The current complete source contains135 build inputs/96 Rust modules. `core/inquiry.rs` is owned by the existing engine; application dispatch, the existing hypotheses operation and task/provider lifecycle use it directly. All four existing provider formats share process guidance and owned tool completions. Without a model, use Investigation → Question and design process. No added runtime dependency. See [process guide](QUESTION-PROCESS.md), [current scope](STATUS.md) and [release notes](../release/NOTES.md). Earlier instructions below remain preserved; latest release facts govern this version.

## App updates and conversation navigation

Turn on **App settings → Automatic updates** to check the RLLM GitHub releases in the background. A newer stable release for your platform downloads into private application storage. RLLM verifies its SHA-256 digest and checks it again on the next opening. Windows opens the RLLM installer, Linux updates the desktop executable in its installation directory, and Android submits the APK to its package installer. Android may ask you to allow RLLM as an installation source or confirm an update. You can see the last update status in App settings. Turning the setting off stops automatic installation.

In a desktop conversation, click the up or down arrow to scroll, click above or below the thumb to move a page, or drag the thumb. Page Up, Page Down, Home and End work while reading. While typing, use Ctrl+Page Up or Ctrl+Page Down to scroll the conversation without moving the caret. The chat header shows the connection label. Its address is available in connection settings.

## Native local page capture

Use ordinary requests or the existing File investigation form. See [Static capture](STATIC-CAPTURE.md) for actual inputs, output and scope.

## Current access and inspection controls

See [Access and data controls](ACCESS-AND-DATA.md) for broad shared-storage, selected-folder and disabled modes; explicit selected-app metadata reads; exclusions; and model data destinations. App inspection does not access private app files or prove spying. Leading malformed tool-call markup is a scoped error, with raw history retained and no execution/replay. This section supersedes older folder-only browsing descriptions below.

# Use RLLM

## Chat controls

The top pencil edits the current connection. The footer's left control selects a saved connection or adds another one. The centered control selects the main-agent profile. The quiet number on the right opens analytics. Changing the connection preserves the thread; the next request uses the selected endpoint/model. Earlier replies retain their original attribution. Finish or cancel the active request before changing its routing.

The plus beside the composer opens conversation actions. On very constrained keyboard layouts, the compact connection menu also provides access to conversation actions and the main-agent picker. The navigation menu keeps **Chat**, **History**, **Workspace**, **App settings**, and **Agent settings** separate.

## Streaming replies

Local chat, chat-completions, Messages and Content connections stream visible text by default. Use the connection pencil → Advanced → **Stream replies** to opt out. Compatible complete JSON replies remain supported. Content standard method URLs derive the streaming or complete-response method for the current request without changing the saved URL; custom proxy paths and unrelated query fields stay intact. Conflicting streaming query options fail before dispatch.

Hidden reasoning/thoughts, signatures and structured tool fields do not become transcript text or input to the approximate rate. Unsupported structured tools/code/media are refused without execution. Completion requires the provider completion signal and a complete HTTP response; cancellation, server error or truncation retains received text marked Interrupted. Provider-reported usage remains separate from the local estimate.

## Refine agent instructions

Open **Agent task / compact context** from the composer menu and choose **Refine agent for this task**. You can supply up to two separate evaluation tasks and select a phrase, exact text, JSON value or SHA-256 check for each. RLLM sends each task to the original and retained instructions after the rewrite. Expected results stay on the device. Select **JSON fields** for training or a held-out task to check specific values. Enter a JSON object such as `{"/result/status":"ok","/items/0/count":2}`. Each pointer is checked independently. Additional fields are allowed. A missing field differs from a field set to `null`. For JSON checks, RLLM can unwrap a reply made up of a single JSON code block. The review records when it did so. A later refinement round must preserve earlier passing checks while adding new ones. Review the separate scores before saving the retained instructions as a new profile. A failed or interrupted comparison leaves the candidate available for review and prevents it from becoming a reusable lesson.

## History and deletion

Open **History** to return to an earlier conversation. Its options control exposes that conversation's actions. **Delete conversation** asks for confirmation and moves the selected chat to **Trash**. Trash can restore the chat or permanently delete that specific item after another confirmation. Closing a confirmation makes no deletion. An active chat's saved draft stays with the trashed conversation.

Create a new conversation when you want independent context. Switching an LLM is not the same as creating a new conversation.

## Appearance and accessibility

Use **App settings → Appearance** for dark/light theme, waves/solid/custom-image background, font family, text scale, and custom text/surface/accent colors. Use **Preview** before saving. **Reset appearance** returns to defaults. Android system text scaling also applies. The supplied interfaces use proportional text; message cards grow with wrapped text.

Custom color combinations can reduce contrast. Choose readable combinations and inspect them at your preferred text size. The APK's current large-font, TalkBack, and keyboard behavior still needs physical-device verification.

## Agents, skills and tools

Give a profile a concrete purpose and a recognizable name, such as **General**, **Planner**, or **Research**. Instructions describe the job; skills supply reusable procedures. Tool access is a separate permission list. A skill cannot grant permissions that the profile lacks.

Example planning instructions:

```text
Clarify the goal, identify missing information, propose practical steps,
and verify results against available evidence. Prefer a read-only tool
when it is sufficient. Explain uncertainty and ask before changing files.
```

Choose callable subagents in the profile editor. Current reviewed nested delegation is bounded to depth three and eight reviewed operations per task. Each child receives its captured profile and assigned connection. Child results return as evidence for the parent; they are not automatically trusted commands.

Review proposed file/network/tool operations before approving them. Cancellation should end the current operation, not erase completed work. A remote request already transmitted may still be running on the server.

## Context and compaction

Set the default compaction connection in **Agent settings → Default models**. Use the conversation's agent-task/compaction actions when you decide to compact. Keep an export of important conversations before experimenting with summaries. Model-generated summaries can omit details; they are not an exact archival copy.

## Refinement

The task refinement workflow captures a baseline, proposes a candidate profile, runs a bounded read-only probe, composes a result, and lets you explicitly adopt the new profile. The original profile and global tool restrictions remain protected. The Refine form has a default-on **Use recent adopted lessons when refining (shared across profiles)** checkbox. It captures up to four valid records from the latest sixteen, with bounded UTF-8 fields. Turn it off to opt out for that refinement. The snapshot stays fixed through review and restart; review shows captured records, truncation and unknown legacy provenance. These untrusted examples enter only proposal/composition user messages, never protected instructions, baseline/probe/chat/delegate/compaction requests or tool permissions. Explicit adoption still creates a separate profile and preserves the original. This does not train model weights or enable automatic background learning or multi-round parallel refinement.

## Workspace and exports

Workspace tools operate on project files; device and remote-storage tools are separately configured and reviewed. Export a conversation/configuration through its corresponding action, or use configured supported storage. Keep original files when an operation reports a partial failure. Current project ZIP bounds are 500 entries, 1 MiB per file and 4 MiB of file data; larger individual-file transfers use a separate bounded transfer path.

Project archive import is still a test-build feature with an outstanding independent repair review. Use a disposable workspace for that testing and keep important files backed up. Do not infer archive acceptance from the successful chat/analytics checks.

## Device attachments

Use **+ → Attach image or document** for screenshots, PDFs, ZIPs, text, or a binary file. Images and documents appear above the composer with a Remove button; documents attach as files by default and leave your draft text untouched. To read a file into the draft as text instead, turn on **Conversation actions → Read attached documents as text**. Press Send to share with the selected model. See [History and attachments](HISTORY-AND-ATTACHMENTS.md) for exact supported formats and limits.

## Agent tasks and child delegation

**Run agent task** starts a standalone task with the selected agent profile and configured task model route under Agent settings → Default models → Default task and child model. Its result is saved in the current conversation; it does not suspend a parent model request. The existing refinement and compaction controls remain separate.

For a child that returns to a parent request, enable the child profile on the parent and permit delegate. The parent proposes a delegate operation for review. Actual child results or failures return once to the captured parent connection; ordinary model prose claiming a spawn does not create a child.

When an MCP server has advertised tool-list changes, a matching notification on its owned server stream or before a successful, correlated tools reply in a POST event stream marks that connection for refresh. Use **Refresh changed catalog** in the tools list or the stream observation after listening ends. A failed refresh keeps the prior complete list and the indication. A complete discovery without an interleaved change clears the indication. Existing tool-call review still applies. See the [MCP tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools).
