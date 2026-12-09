# Shared OCI Hangars and worker tool requests

**Status** — Approved for synthetic implementation and qualification.
This qualification does not enable protected deployment. See the
[security test report](../SECURITY_TEST_REPORT.md#shared-hangar-and-dedicated-research-retirement)
for evidence and platform limits.

**Decision** — Replace dedicated Research provisioning with one
environment and tool-request capability for Native Operatives and
isolated Contractors once parity is demonstrated. Keep clean-room as a
playbook that proves the capability, not as a separate runtime.

## 1. Desired behavior

A Director can choose an approved OCI environment for an Assignment in
chat or through the CLI. A running worker can ask for a tool it lacks or
a different approved version of a tool it already has. It explains why.
AREA51 evaluates the request against policy, presents an exact review
when needed, and reports the result to the worker.

There are two successful outcomes:

| Change | What happens to the worker |
| --- | --- |
| Additive tool bundle or side-by-side version | The broker makes the approved tool available in the existing Hangar. The worker uses it on its next invocation. Its running session and VM stay alive. |
| Base image, shared libraries, global package changes, or runtime replacement | The worker stages its work, then explicitly requests cutover. AREA51 starts a successor Hangar and delivers the approved checkpoint. The logical Assignment stays the same. |

An adapter may support initial OCI launch without supporting mid-run
requests, hot activation, or native session resume. AREA51 reports these
capabilities separately. It does not pretend that restarting a process
with a saved note is native session resume.

## 2. Common launch and request contract

- **Launch.** AREA51 owns boot, broker, mounts, storage, identity and
  networking. The OCI image supplies Linux userspace. Image metadata
  cannot request host access or replace AREA51's boot entrypoint. Unmodified
  Contractor runtimes launch through their approved adapters and account
  paths. Worker profile, provider authorization, and environment selection
  remain separate.
- **Request.** The same broker operation is reached from the Native
  worker, a supported Contractor tool bridge, and Director chat or CLI.
  The caller names a catalog capability or version preference and supplies
  a bounded technical justification. Unlisted tools can be requested for
  catalog review, but the request cannot name an arbitrary URL, repository,
  installer command, host path, or plugin to run. The broker derives
  requester and Assignment identity from the authenticated channel.
- **Resolve.** The broker selects a platform-compatible profile and binds
  the exact base, packages and transitive dependencies, trust source,
  effective configuration, activation mode and resource limits. Tags and
  version ranges are discovery inputs, not approvals. A changed dependency,
  digest or activation mode invalidates prior approval. An environment
  cannot silently switch sources or profiles.
- **Authorize.** Policy returns preapproved, review required, or denied.
  Policy-based approval only applies inside a Director-defined source,
  capability, version and budget envelope. It never means that any
  nonempty justification is sufficient. The exact approval binds the
  Assignment, requesting execution and identity, selection, policy version,
  expiry and activation mode. Revalidate at reservation and activation.
  Public acquisition receives only approved package or image coordinates,
  not worker notes, files, prompts, or private diagnostics.
- **Record.** Requests, approvals, activation outcomes and successor
  identities use one durable ledger. Status is visible only to authorized
  callers. Use idempotency keys for retries and one environment transition
  at a time per Assignment. A policy change, expiry or revocation must
  prevent a pending request from being spent against stale authority.

Public lifecycle equivalents are request, status, review, approve,
checkpoint, and activate. These are behavior requirements, not a commitment
to exact command names. CLI, chat and workers use the same contract.
The Director assistant discovers it through shared help, with no
clean-room workflow embedded in the system prompt.

## 3. Additive activation in the current Hangar

1. Prepare or obtain a verified, self-contained bundle without access to
   Assignment data or credentials. The first supported hot path is a
   curated, relocatable bundle. Do not assume arbitrary APT packages can
   be safely installed in place.
2. After authorization, publish it through a bounded guest-side operation
   in an AREA51-owned read-only tool location. Expose only the package
   contents selected by policy. No new host filesystem share, guest mount
   privilege, or model-controlled installer. Do not mutate the global
   package database, base libraries, default loader, or the running
   harness. Existing versions can stay side by side.
3. Return the resolved tool name, version and supported invocation path
   to the worker. A running process does not necessarily see a new PATH.
   The adapter must either expose the tool for the next call or report
   that hot activation is unsupported. Do not silently restart.

The installed tool executes with only the worker's existing scoped
authority. Tool installation approval grants no network access, account
change, new input, cross-Cell access, or permission to release results.

## 4. Checkpoint and base cutover

1. **Offer the transition.** The broker returns the approved environment
   selection and tells the worker that cutover requires staging. Approval
   alone never stops the running worker.
2. **Stage.** The worker selects files through AREA51's staging tools and
   writes a continuation note covering progress, verification, blockers
   and its next action. It can include uncommitted work and explicitly
   selected untracked files. It does not need to commit to Git. AREA51
   validates paths and types, applies limits, hashes the staged bytes and
   note, preserves their confidentiality, and durably acknowledges the
   immutable checkpoint. It does not copy host or guest home directories,
   credentials, runtime sockets, process memory, or complete model
   transcripts by default. Required inputs are separately restaged under
   their existing grants.
3. **Request cutover.** The worker references the checkpoint and exact
   approved environment. AREA51 revalidates both. An empty, missing,
   modified or stale checkpoint cannot trigger cutover. An explicit
   reviewed no-work checkpoint is allowed when there is nothing to keep.
   Quiesce the old worker before the final handoff so writes after staging
   are not silently lost. If the workspace changed, stop cutover and
   return control so the worker can stage again.
4. **Provision and replace.** Provision without task data. If an
   installer runs, establish that no installer processes survive into
   task execution. If that cannot be verified, use a separate disposable
   provisioning Hangar and admit only a validated read-only result.
   After the successor environment passes admission and the previous
   worker is retired, restore only the authorized checkpoint and inputs
   into a fresh writable workspace. The successor has a fresh execution
   identity and shares the same Assignment lineage and remaining budget.
5. **Resume or recover.** Give the successor the note, approved files,
   and a receipt showing what changed. Use provider-supported native
   session resume only when the adapter proves it does not inherit
   unauthorized state. Otherwise start a fresh model session with the
   approved checkpoint. Failed admission or restore leaves the checkpoint
   intact and a clear recoverable status. Never run two active task
   executions during cutover, replay side effects automatically, or
   silently fall back to a different image, account or model.

The worker decides what work is meaningful to stage. AREA51 is responsible
for durability, authorization and recovery. A task checkpoint is not a
machine snapshot and does not claim to preserve running processes.

## 5. Implementation order and non-goals

1. Extract a shared environment selector and request ledger from the
   verified OCI graph, materialization, launch and package-policy code.
   Preserve existing exact-digest, offline import and offline-only
   behavior. Introduce no new package manager or general workflow engine.
2. Wire Native Operatives to shared launch, request, hot activation, and
   checkpoint/cutover. Keep the fixed static analysis tool as a reviewed
   profile and adapter, not a provisioning API.
3. Rebuild clean-room orchestration on ordinary Assignments, scoped
   input artifacts, the common tool request, Clearance and independent
   verification. Retire the dedicated Research *provisioning* entry
   point only after parity. Keep legacy evidence readable, but do not turn
   old approvals into live generic grants.
4. Wire Codex and Claude Code to shared OCI launch where supported, then
   qualify each adapter's request bridge, additive activation and
   checkpoint/resume behavior independently. Keep existing reviewed
   provider and account restrictions intact. Label and disable any
   capability that cannot be qualified for a runtime/platform pair.

Qualification starts with Linux x86-64 because that is the existing OCI
launch evidence. Apple silicon must satisfy the same contract on real
hardware before the feature is reported there. Host and guest platform
identities are separate. No generic guest network access, host fallback,
production enablement, arbitrary third-party registry integration, or
new provider permissions are part of this change.

## 6. Approval gates

| Gate | Evidence required |
| --- | --- |
| **Native additive** | An ordinary coding Assignment starts without a required build tool, requests it, uses it and verifies useful work without a worker process or Hangar restart. Same live identities before and after. |
| **Native cutover** | A worker receives approval for a new base, stages uncommitted work and a continuation note, triggers cutover, and successfully continues from those files. New execution identity, same Assignment. A failed cutover preserves the checkpoint and does not silently relaunch elsewhere. |
| **Clean-room parity** | A local Director assistant plans from a brief. A Research worker calls the shared tool request, receives the tool only after approval, and produces a behavioral spec from a synthetic reference. Implementation sees only the separately approved spec revision. Independent verification accepts the replacement and rejects a deliberate mismatch. No clean-room branch in the tool broker. |
| **Contractor parity** | For each advertised adapter/platform pair, prove approved OCI launch plus the mid-run request and transition modes claimed in its capability report. Confirm no credentials leak to installers, checkpoints or tool metadata. Where native session resume is advertised, prove it rather than inferring it from a successful relaunch. |
| **Enforcement and recovery** | Test wrong workload or Cell, forged or replayed requests, revoked policy between review and activation, changed digests or dependency closure, partial installation, use of an unapproved tool version, unsupported hot activation, changed workspace after staging, out-of-scope files, budget transfer, process teardown and restart recovery. Verify that installer processes cannot read task canaries, and no sibling or subsequent unrelated Assignment sees tools or checkpoints from the prior run. |
| **Operator experience** | The Director can review and approve from chat or CLI. A completion notification cannot change authority or block the exact approval flow. Help agrees with the installed command surface. |

The private reference is not a development fixture. This spec authorizes
no private trial. Use independent synthetic inputs to qualify the shared
flows first. Record actual results and unsupported configurations
without counting a mocked or skipped run as a pass.
