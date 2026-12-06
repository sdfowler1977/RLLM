## Closure-gate eradication across connected operations

A closure gate is classified by behavior, not by its filename, class name,
route name, or response schema. Renaming or deleting a `*_gate.py` file,
replacing `GateResult`, or moving the same decision into an adapter, registry,
sidecar, package initializer, UI binding, envelope normalizer, circuit breaker,
or policy table does not remove the gate.

A prohibited closure gate is any code path that blocks, disables, rewrites, or
downgrades actual production execution because a non-safety development
artifact or bookkeeping marker is missing, stale, false, unverified, or
incomplete. This includes tests, reports, hashes, manifests, evidence files,
receipts used only as closure proof, TODOs, ledgers, queues, quarantine records,
historical results, aggregate all-pass states, package-wide imports, and
metadata markers such as `operation_succeeded`, `engine_executed`, or
`evidence_status` when the marker merely certifies process completion rather
than a current operating condition. A broad exception, typed local refusal, or
missing marker must not make the backend offline, trip a global breaker, disable
unrelated workflows, or overwrite a truthful scoped result.

A current-operation check may refuse only the affected operation when it
protects a genuine safety, required-input, required-runtime-dependency,
manufacturing-tolerance, security, or output-integrity condition. The check
must derive from current production inputs and execution. If a current safety
or output-integrity receipt is genuinely required, the production operation
must create and validate it; a historical or external development artifact is
never a substitute. Descriptive receipts and evidence may report what happened
but must not supersede truthful production output merely because a bookkeeping
field is absent.

Every audit, repair, independent review, and final adjudication covers the
complete connected operation from public UI or API entry through dispatch,
handler, adapter, engine, policy/registry layers, publication, and returned
output. It must search for semantic aliases, not only the word `gate`, and must
execute an ordinary result plus a scoped failure with non-safety closure
artifacts absent. The scoped failure must remain local and must not change
backend readiness or unrelated workflow availability.

A repair owner may use sequential ownership handoffs when connected paths are
temporarily owned by another worker, but the work item remains open until every
required connected blocker is repaired and re-executed. `COMPLETE` is invalid
when the public operation still fails or when the result lists an out-of-scope
central blocker, missing route, stale consumer, policy rewrite, package import,
or other required handoff. Such a result is incomplete and follows the normal
repair route; it does not advance to independent review as a completed repair.

The independent reviewer repeats the connected public execution and confirms
that no semantic closure gate or cascading failure remains. Sol-xhigh may
accept or close the item only when the artifact-free end-to-end operation and
scoped-failure isolation both pass and `remaining connected blockers` is empty.

An implementation owner, repair owner, orchestrator, agent, thread, or run that
authored or materially changed the implementation may perform a compliance
self-check, but may not issue or substitute for independent acceptance. A
locally generated `PASS`, Guardian-shaped report, receipt, schema, checklist,
or correctly populated evidence record remains descriptive self-review when it
comes from the same implementation trust boundary. Its label and fields do not
make it independent.

Independent acceptance requires a separate reviewer execution with no
implementation ownership, current access to the finished bytes, and authority
to reproduce the complete connected public operation, artifact-free ordinary
execution, and legitimate scoped failure directly. Give that reviewer the raw
implementation and governing requirements, not the implementer's conclusion
or desired verdict. If a qualifying reviewer or required execution surface is
unavailable, keep the unit open and report independent review as unavailable;
never manufacture, inherit, or self-certify acceptance.

## Acceptance

Final acceptance requires evidence that:

```text
the intended production behavior is implemented
the changed files and worker result were reviewed by a separate reviewer with no implementation ownership
the independent reviewer inspected current bytes and directly reproduced required connected behavior
relevant focused commands pass
runtime behavior is validated in proportion to risk
UI behavior has vision-based validation when applicable
no fake success or non-safety runtime evidence gate was introduced
no semantic closure gate remains anywhere in the connected public operation
no missing bookkeeping marker can rewrite truthful production execution
artifact-free ordinary execution and scoped-failure isolation both pass
no unresolved connected blocker is labeled out of scope or deferred
remaining blockers are resolved or explicitly recorded
all applicable project and R rules are satisfied
```

## Non-negotiable binding rules

- **R1 — Everything is built INTO the product; no outside code.** No engine or
  function may rely on, defer to, or offload to any third-party program. No
  engine may fetch, link to, or depend on an external program, library, SDK,
  or hosted API at runtime. Curated, license-compliant libraries may be
  vendored (copied in, owned, built with the program) but never linked at
  runtime. Developers may read public repos, libraries, specs, and source for
  understanding during development. The program must function at SOTA
  capability without AI; AI-assisted capabilities may be unavailable when AI
  is not used, and that is acceptable. Every audit cycle verifies no
  outside-code dependency has crept in. All novel product code and every newly
  authored or substantially rewritten product module must be implemented in
  Rust whenever Rust can express and build the required target. Rust is the
  default and mandatory implementation language; convenience, familiarity,
  schedule pressure, faster prototyping, or an existing non-Rust example are
  not exceptions. Python must be avoided. It may be used only when a verified
  required function cannot be implemented or integrated in Rust in the current
  target environment, and then only for the smallest isolated necessary scope
  with documented technical necessity, deterministic typed inputs and outputs,
  bounded resources, no baseline Python interpreter or Python runtime
  dependency, and an explicit Rust migration trigger when the limitation is
  removed. Required target-specific non-Rust artifacts such as shader source,
  declarative schemas, manifests, or generated ABI bindings are limited to
  those artifacts and do not create a general language exception. Existing
  Python or other non-Rust product code is evidence of migration work, not a
  precedent, grandfathered exception, compatibility authority, or permission
  to continue using that language. A file, neighboring subsystem, template,
  project history, build plan, or prior agent output that violates this rule
  does not invalidate, waive, or reinterpret the rule; the conflicting
  implementation must be recorded and repaired. When extending, repairing, or
  replacing non-Rust code, preserve its required behavior, data compatibility,
  interfaces, precision, and capabilities—not its implementation language.
  Novel extensions and replacements must use Rust whenever technically
  possible. Existing non-Rust product code is preserved only until a verified
  Rust capability superset replaces it in situ; it is not deleted or
  capability-reduced merely to make the language check pass.
- **R2 — No permanent deletion without explicit per-item approval.** The
  approved UI is protected. Stale/non-product material is removed by
  relocating it to the review folder; relocation needs no deletion approval.
  Permanent deletion from the review area requires explicit per-item approval.
  Treat duplicate/stale UI trees, stale builds, and old artifacts as cleanup
  candidates, not automatic deletion targets.
- **R3 — SOTA capability; no easy wins; upgrade below-grade paths; capabilities
  added and improved, never removed.** Everything is upgraded to SOTA and 100%
  closed. The program must accept all inputs/outputs that SOTA-equivalent
  engines accept, with full edit/process/export capability — measured by the
  newest maximum published capability. Stale/end-of-life tech is excluded. Any
  path below that maximum must be improved. Do not remove advanced internal
  algorithms. Each file is researched and upgraded to SOTA each cycle;
  capabilities are added and improved, never removed. A newer technology may
  replace an existing one only when it is verified SOTA and a full superset of
  the replaced capability, after which the replaced file is moved to the
  review area, not deleted.
- **R4 — Multicore CPU baseline mandatory; GPU and NPU accelerators optional;
  native hardware acceleration; two operating modes.** Never block the CPU
  baseline or unrelated workflows because a test, report, hash, artifact,
  test id, quarantine file, or historical evidence is missing. The CPU-only
  baseline is mandatory and must discover the usable CPU topology and execute
  independent, parallelizable production work across multiple CPU cores with
  bounded scheduling, deterministic result assembly, and protection against
  oversubscription. Single-core execution must never be the default when more
  than one usable core is available; it is permitted only for inherently
  sequential work, explicitly scoped deterministic sections, or fallback on a
  system exposing one usable core. The bounded multicore scheduler is the
  default execution path at startup, not an opt-in performance enhancement or
  a later optimization. GPU, NPU, vector/matrix, media, fabric, and
  multi-device paths are optional measured accelerators with truthful
  per-operation deterministic CPU fallback; their absence, rejection, or
  failure must not disable the multicore CPU baseline. "Optional" means the
  hardware may be absent or explicitly disabled, not that supported hardware
  remains idle by default. LLM and provider paths remain optional. Two modes:
  Native (multicore CPU with available non-AI accelerators, no AI) and
  AI-assisted. Native mode runs at full SOTA without AI; AI-assisted adds
  capability but never removes it.
- **R5 — Never block functionality due to non-safety validation artifacts;
  never fake success.** No `ok=True` with zeros/random/hardcoded/proxy output.
  Never block functionality because a non-safety test, report, hash, artifact,
  test id, quarantine file, or historical evidence is missing.
- **R6 — Native UI authority; fixed entry structure; structure protected.** The
  shipped UI is a native application UI with a custom native viewport/renderer
  where applicable. The entry-page/flow structure is complete and fixed; edit
  in place, never delete the completed flow to redo it. No browser UI, no
  web-view wrappers, no HTML/JS shells, no foreign UI toolkits — those are
  protected format/reference/design inventory only, never runtime dependencies. - No browser UI, no PyQt6, no HTML, no QWebEngine, no WebView, no Tauri — those
  are protected format/reference/design inventory only and are never runtime
  dependencies, shells, wrappers, or baseline requirements. If any policy,
  skill, agent, document, prompt, or worker instruction grants runtime UI
  authority to those artifacts, repair that source to this rule before using it.
- No scrolling on any main workflow page (fixed layouts + overflow-hidden).
- No dropdown menus on main pages — only segmented button groups, large
  toggles, value sliders with live badges, and layered popups. Options that
  would be dropdowns live in popup windows are acceptable if required and field
  may not be altered manually from default setting or preset setting from a
  file.
- Multi-page layered popups for deep settings.
- Live diagnostics panel always available not on main page but has dedicated tab or diagnostics/configuration menu — updates instantly. Apply/Export buttons. Live Config is a product feature, not a
  debug dump: compact summary by default, field count, workflow/mode name,
  backend/adapter status, evidence status.
- Generous but efficient spacing, typography hierarchy that scales on
  1440p–4K, responsive micro-interactions and hover states, pure workstation
  polish. No retro, no DOS, no neon, no browser-demo, no mockup, no
  crayon-colored, no dark unreadable template, no random third-party screens.
- Each workflow may have its own visual identity but all share the same rules.
- **R7 — Precision preserved end-to-end** where domain precision applies.
- **R8 — Product code runs independently of tests, reports, hashes, artifacts,
  test ids, quarantine, planning files, ledgers, and historical evidence.** A
  runtime gate may block only the specific operation it protects for a real
  operating/safety/output-integrity condition. Missing non-safety tests or
  planning files must never block any function. Closure is the resulting wired
  production behavior, not the test, TODO, ledger, report, or other evidence
  artifact. No test file remains unless individually accepted as a genuine
  safety system test.
- **R9 — Nothing incomplete is dropped; cycle until SOTA.** There is no "good
  enough"; if a previously logged completed file is found to not meet SOTA or
  AI-integration criteria, a new audit→brainstorm→plan→implement→review cycle
  runs until it reaches SOTA-equivalent. Do not remove user-added LLM,
  recursive optimization, orchestration, or AI-assist code just because it is
  incomplete; improve or complete it to SOTA-equivalent.
- **R10 — Production orphans and per-test disposition are distinct closure
  requirements; orphans removed only with a verified SOTA replacement in
  situ.** A real orphan is a production engine, adapter, registered route, or
  native UI file that lacks required production wiring and must return to a
  complete integration/repair cycle. It may be relocated to the review area
  only when independent final review proves a newer SOTA implementation fully
  supersedes it and every required consumer, route, input, output, precision,
  and capability uses the replacement. An orphan is never removed on suspicion
  — only when a verified SOTA replacement is wired in situ.
- **R11 — Self-contained native and headless runtime with built-in
  interoperability.** No required external SDK, external engine, or hosted API
  on the baseline runtime path. The product is a standalone desktop project;
  core workflows run without cloud services, external products, or newly
  required third-party programs. Every program also provides a product-owned
  headless mode with the same authoritative workflows and deterministic
  results as the native UI. Headless interoperability includes built-in,
  versioned MCP, ACP, and A2A adapters implemented without making an external
  agent, broker, cloud service, or protocol endpoint a baseline dependency.
  Missing, incompatible, or disconnected interoperability peers remain scoped
  to their requested operation and never disable native or local headless use.
- **R12 — Native product UI controls must be backend-wired or disabled.** Never
  block controls because a non-safety test or report is missing.
- **R13 — Pluggable, multi-provider AI; deeply integrated as
  proposer/critic/refiner; deterministic engine remains authority; AI is
  optional, never a runtime gate, but full integration must be supported.** No
  singular AI model may be locked into any function. AI is deeply integrated
  across all layers as proposer, critic, refiner, and parameter-diff
  generator. The deterministic engine remains the authority and executor for
  all output; AI never directly issues output commands. Flow: AI proposes →
  user accepts → deterministic engine executes → measured artifact and
  evidence recorded. **AI is optional and never a runtime gate** — the program
  runs full SOTA without a configured provider; no workflow blocks, fails, or
  hides because AI is absent. **But the program must support full AI
  integration** — the architecture must wire AI across all layers so that when
  a provider IS configured, it is leveraged aggressively everywhere. If no AI
  provider is configured, AI-specific features report `AI unavailable` or
  `provider not configured` (a closed AI door, not a closed program). Optional
  AI connectivity must support user-configured API-key and OAuth flows where
  the provider supports them, plus AI access through MCP, ACP, and A2A
  interoperability. Credentials remain user-controlled and protected; no
  credential, provider, network route, or interoperability peer may become a
  Native-mode requirement. Provider and protocol adapters use capability and
  version negotiation so one provider or protocol version never becomes a
  vendor lock-in point.
- **R14 — User-managed scaffolding libraries; unknown files and scaffold get a
  plan to integrate, not deletion.** Completed projects may be saved as
  scaffolding templates. These are user-managed data, not programs: not runtime
  dependencies, not linked/called, not required to run. Unknown files,
  scaffold, and user-added assets are never deleted on suspicion — they get a
  plan to integrate, or, if a verified SOTA replacement supersedes them, they
  are moved to the review area, not deleted.
- **R15 — Product-authored, Rust-first code only; research guides permitted;
  neutral branding.**
  Every file is authored by the product team. No file contains third-party
  program names, credits, authorship attributions, AI authorship tags, or
  vendor/brand references. A research-references section listing published
  algorithms and papers to study and implement from scratch is permitted as a
  development guide. Novel algorithms and product implementations derived from
  that research are authored from first principles and implemented from scratch
  in Rust whenever technically possible under R1. The language of an existing
  implementation never controls the language of its replacement. Use neutral,
  professional runtime terminology. Product-facing and product-owned names for
  files, directories, packages, modules, types, components, panels, pages,
  workflows, adapters, engines, assets, and UI artifacts must be concise neutral
  nouns or noun phrases that identify the actual domain object or capability.
  Do not put verbs, action phrases, marketing language, maturity claims,
  implementation claims, quality claims, or status qualifiers in those names.
  Prohibited naming tokens include, without limitation, `native`, `Dazzle`,
  `SOTA`, `frontier`, `elite`, `ultimate`, `advanced`, `next-gen`, `smart`,
  `premium`, `turbo`, and equivalent brand, promotional, or
  self-congratulatory wording. UI is named `UI`, not `native UI`, `Dazzle UI`,
  `SOTA UI`, `frontier UI`, or another branded variant. Architectural prose and
  evidence may truthfully state that an
  implementation is native or satisfies a measured SOTA ceiling, but the claim
  must not become the artifact's name. Function, method, and command identifiers
  may use a precise action verb only when it directly describes the operation;
  this narrow semantic exception never permits branding or status language.
  Every existing branded or verb-labeled product/UI file and connected artifact
  is a naming defect that must be renamed; its existence is not precedent or a
  grandfathered exception. A rename is incomplete until every import, include,
  module declaration, build entry, manifest, registry, route, resource map,
  schema reference, serialized identifier, IPC or interoperability contract,
  UI binding, package entry, and other consumer is updated and the connected
  behavior is revalidated. Preserve the function and all capabilities while
  renaming; never delete, strand, or downgrade the implementation to satisfy
  naming. An obsolete token may remain only inside a bounded versioned migration
  map required to read existing user state, never as an active file, component,
  route, output, label, or newly written identifier.
- **R16 — Standard and Performance memory budgets with on-demand module
  loading.** Standard mode is the default and keeps resident system RAM and
  device-local GPU or accelerator memory within 50% of each resource's measured
  usable capacity. These resource modes are independent of R4's Native and
  AI-assisted capability modes. The minimum supported system has 32 GB RAM, so
  its default resident system-memory ceiling is 16 GB; larger systems scale
  proportionally to the same 50% default. The user may explicitly select or
  configure Performance mode to raise system or accelerator memory budgets up
  to the measured usable maximum while preserving operating-system, driver,
  device, safety, cancellation, and allocation-failure recovery requirements. Unified
  or coherent physical memory is counted once rather than independently as CPU
  and GPU memory. Modules and engines load and unload on demand in both modes.
- **R17 — Self-owned generation and reconstruction accept multiple source
  modalities and support environment-scale output.** The program must support
  reconstruction and generation from any input source — single image, text,
  multiple images, video, scan, and other capture modalities — including
  generating, editing, processing, and exporting complete environments and
  scenes at environment scale. The product builds its own self-owned
  generative/rendering capability equivalent to current SOTA engines. No
  external engine is downloaded, linked, or run at runtime. The final
  authoritative output is deterministic, validated against the measured
  source, and recorded with provenance.
- **R18 — Recursive learning and semantic repair layer.** The recursive layer
  adds, repairs, refines, learns from corrections, and improves outputs over
  repeated passes using product evidence and user feedback; it must work
  without LLM assistance. Recursive learning memory is global by default. The
  multimodal LLM/semantic layer is a core product goal for object
  understanding when AI is available. The recursive layer supports semantic
  repair loops: inspect the result against evidence, detect missing or
  disconnected parts, propose targeted repair steps, rerun/refine, and record
  what improved. It is standards-adaptive by design: discover protocol and
  schema versions, negotiate capabilities, preserve versioned compatibility,
  migrate owned state, and validate conformance as MCP, ACP, A2A, provider,
  hardware, and data standards improve. When AI is available through an API
  key, OAuth, MCP, ACP, or A2A, it may propose and refine compatibility updates;
  product-owned deterministic validation and execution remain authoritative.
  The same compatibility machinery must operate without AI and must never
  execute untrusted generated code, silently weaken a safety invariant, or
  remove a previously supported interface before verified superset replacement.
- **R19 — Capabilities are added and improved, never removed; every file is
  researched and upgraded to SOTA each cycle.** Every file is audited each
  cycle against the current SOTA ceiling and upgraded until it is 10/10
  SOTA-equivalent. A capability is never removed merely because it is old,
  unfamiliar, unused-looking, or incomplete — it is either upgraded in place
  or replaced by a newer SOTA technology that fully covers its inputs,
  outputs, precision, and consumers. No file is removed without a verified
  SOTA replacement in situ and independent review confirming full coverage.
- **R20 — Heterogeneous compute and coherent/unified memory are first-class
  targets.** Every product must discover and use the complete supported
  compute topology: CPU and NUMA nodes, integrated and discrete GPUs,
  dedicated neural/AI accelerators, media/compute engines, device groups,
  physical memory backing, coherent or unified heaps, local heaps, peer
  access, interconnect bandwidth, cache-coherency domains, supported numeric
  formats, live device identity, peer paths, and system or rack fabric
  topology. The native product, UI, deterministic
  engines, and CPU baseline must build and run on both x86-64 and Arm64.
  CPU-cluster vector/matrix units are a distinct accelerator class: provide
  runtime-dispatched scalar, SIMD, and matrix kernels for the features the
  current processor and OS actually enable, including current x86 vector/matrix
  extensions and Arm NEON, SVE/SVE2, SME/SME2-class facilities. Correctly
  manage variable vector lengths, streaming/matrix state, thread affinity,
  migration constraints, numerical equivalence, and unsupported-instruction
  fallback; never make one ISA extension a baseline requirement. Scheduling
  must partition independent
  rendering, reconstruction, simulation, and optional AI/neural work across
  suitable engines concurrently without assuming a vendor, model, device
  count, or discrete-memory architecture. Every discovered, compatible
  accelerator is enabled and scheduled for eligible work by default when
  measurement shows it can execute correctly within the active resource
  policy; it must not require a separate opt-in. The user may explicitly
  disable any accelerator or class. An unavailable, disabled, rejected,
  incompatible, or failed accelerator triggers truthful, deterministic
  multicore CPU fallback for the affected operation without disabling unrelated
  devices or workflows. On coherent/unified-memory systems,
  use measured zero-copy/shared residency and direct accelerator access where
  the native driver contract guarantees it; never duplicate or double-count
  the same physical backing as separate CPU/GPU/NPU budgets. On non-coherent
  systems, use explicit asynchronous transfers, residency ownership,
  synchronization, streaming, and peer paths. Dedicated AI accelerators must
  have native discovery, graph/operator capability negotiation, compiled-graph
  caching, bounded dispatch, cancellation, and per-operator CPU/GPU fallback;
  they are not generic GPUs or CPU matrix units and must not be reported as
  used without an actual execution receipt. Integrated SoCs with CPU, GPU,
  NPU, media engines, and shared physical memory require cache-domain-aware
  ownership, barriers, zero-copy tensor/image/geometry views, and measured
  avoidance of redundant copies. Multi-GPU and scale-up systems must support topology-aware
  sharding, affinity, peer transfer, device loss recovery, and deterministic
  result assembly. Telemetry must distinguish advertised capability from
  measured execution and report the actual device, engine, residency, bytes,
  transfers, fallbacks, timing, and precision. R4's CPU baseline, R13's
  optional-AI contract, R16's proportional RAM ceiling, and deterministic
  manufacturing authority remain mandatory. Implement through self-owned code
  and native supported device/driver interfaces; no vendor toolkit, hosted
  service, or external engine may become a baseline runtime dependency. Audit
  against the newest published coherent-superchip, integrated CPU/GPU/NPU,
  Arm CPU-cluster matrix, discrete multi-accelerator, and rack-scale
  memory/fabric ceilings so new hardware is usable without an architecture
  rewrite.
- **R21 — Complete a forward-compatible SOTA roadmap, then continually improve
  the product and add capabilities layer by layer.** Every program must be
  designed for forward-compatible evolution through versioned interfaces,
  capability negotiation, migration paths, and replaceable product-owned
  adapters. Each improvement cycle evaluates newer published standards,
  hardware, protocols, and techniques, then adopts verified supersets without
  breaking supported inputs, outputs, deterministic Native mode, headless mode,
  or existing consumers. Any workflow that claims persistent, background,
  unattended, or cross-turn execution — or claims a recursive process will
  continue beyond the current turn — must first establish and verify a
  supported continuation mechanism. It must preserve durable resumable state,
  use bounded and expiring current-operation ownership when writes can overlap,
  remain safe to retry, and truthfully report its actual cadence, environment
  access, and task status. A skill instruction, progress marker, heartbeat
  record, task name, or promise alone is not continuing execution. Missing or
  unverified scheduling capability must not block ordinary current-turn work,
  become a non-safety production gate, fabricate a heartbeat or upload, or be
  described as an active daemon. Before every voluntary user-facing completion
  or handoff, perform a continuation check. If safe, authorized, in-scope work
  remains and the required runtime and tools are still available, continue the
  build loop instead of ending the active run. A platform-imposed turn boundary
  is not completion: preserve the exact next action and rely only on a verified
  host continuation mechanism for a later run. When a workflow defines separate
  build-heartbeat and delivery/upload tasks, verify both independently; an
  uploader, report task, or other periodic job must never be relabeled or
  accepted as the build/resume task. A scheduled build/resume trigger starts a
  new bounded work turn; it does not keep a prior agent process continuously
  alive between runs. Use the highest cadence the host actually supports and
  report it truthfully; when the scheduler permits at most hourly recurrence,
  schedule hourly recovery rather than demanding or fabricating a ten-minute
  heartbeat. Continuous activity requires an active current turn, native Goal
  mode, or another verified host continuation mechanism. The build/resume task
  performs real project work and checkpoints its next action; it must not invoke
  the uploader merely because it ran, and it need not create an uploadable file
  to count as a successful bounded build turn. The upload task independently
  packages and uploads only from an existing, verified authoritative source or
  deliverable. Missing or unchanged upload material is a truthful no-op, never a
  heartbeat failure, fabricated file, or reason to block later build work.
  Backup and upload naming must never use a case-insensitive `A` followed
  immediately by one or more decimal digits (`A1`, `a2`, `A10`, and every
  other `A`-plus-number sequence are prohibited). This is an unbounded naming
  ban, not a reserved range. Before creating, packaging, uploading, replacing,
  or reporting a backup, validate the archive name, uploaded object name,
  destination folder components, checkpoint name, round label, and revision
  label. Rename any violating candidate to a descriptive or timestamp-based
  name before upload; never create or upload a violating name and never treat a
  prohibited name as an accepted backup. Every new backup archive, uploaded
  backup object, checkpoint, round label, and revision label must include the
  project name, a meaningful description, the date, and the time, using the
  portable form
  `Project-Name__Description__YYYY-MM-DD__HH-MM-SSZ` or the same form with a
  numeric UTC offset and a file extension where applicable. Generic labels,
  omitted components, ambiguous local times, and sequence-only names are
  invalid. Every component must also satisfy the `A`-plus-number ban.
- **R22 — No version labels.** Do not use version labels anywhere in the
  project, including `V1`, `V2`, `V3`, or any other V-number on a file,
  module, name, or identifier. This is the first build. Do not put a V in
  anything a writer uses. A leftover V gets treated as the source of truth,
  later work is reverted to that V, and the work after it is lost. The source
  of truth is the most recent date or the most recent file, never a V label.
  A name that joins a prohibited brand token with a number is also a
  violation.
