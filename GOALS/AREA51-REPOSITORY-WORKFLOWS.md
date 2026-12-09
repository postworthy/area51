# AREA51 repository workflow qualification

Status — All six gates passed on the frozen candidate below. This is a follow-on to the completed
[Functional MVP](AREA51-FUNCTIONAL-MVP.md), not a change to its verdict.

## Outcome

The main AREA51 product can complete all six repository workflows below using
ordinary Director chat, reviewed Assignments, and isolated execution. A single
reproducible qualification run reports PASS, FAIL, or BLOCKED for each gate.
No gate passes on a mock alone or because an artifact merely published.

## Acceptance gates

| ID | Observable pass condition | Retained evidence |
|---|---|---|
| RW-01 | Touch a small range in a ≥1 MiB source file and add a test in a second file. The model receives only requested approved ranges. Both edits publish as one batch after the tests pass. A stale second base publishes neither edit. No silent truncation. | Reviewed path and digest manifest, cumulative disclosure receipts, atomic publication records, positive and stale-base test results |
| RW-02 | Change one field across at least five named paths spanning loader, validator, CLI, test, and docs. Complete with one reviewed grant, and deny an ungranted sibling. | Explicit path scope, final digest per file, compatibility tests, denial and absence of sibling canary |
| RW-03 | A fresh worker starts from the exact output of RW-01 and makes another targeted edit. The previous worker’s scratch, transcript, and credentials do not carry over. | Base digest continuity, separate run and guest identities, residual-state and denied-access checks, follow-on test results |
| RW-04 | Update a benign dependency and regenerate its lockfile using a pinned, locally staged dependency bundle. Install/build and tests run in isolation. A missing or altered dependency cannot trigger a fallback network fetch. | Input manifest, lockfile diff, provenance, network-denial evidence, deterministic build and tests |
| RW-05 | Run a reviewed Python project check inside first-class AREA51 Assembly, in an independent guest. Report published and verified separately. An invalid patch cannot earn the verified verdict. | Approved invocation/profile, positive and negative Assembly receipts, exit status and bounded diagnostics |
| RW-06 | Submit three Assignments through one previously authorized inference account from Director chat. Queue contention instead of failing on the credential lock. Resume queued work after a console reconnect, and cancel one queued run without dispatch or replay. | Queue/order events, dispatch counts, reconnect/cancel receipts, account isolation and final chat status |

## Capacity and authority

Use bounded transfers and one reusable growth policy rather than removing parser
and resource ceilings. Measure patch size, staged bytes, actually disclosed bytes,
path count, queue wait, and limit hits independently. Use representative public or
synthetic data and preserve the baseline percentile analysis alongside the actual
results. Capacity may grow inside an already reviewed envelope. It cannot create
new file grants, add model recipients, broaden verification commands, or bypass
revocation. Report hard ceilings with a concrete remediation instead of silently
truncating or restarting work.

Authorized scope is implementation in the AREA51 checkout, disposable benign
fixtures, local models, and previously approved host/runtime and account routes
only where the existing approval applies. Qualify the repository workflow on
Linux x86-64 and run the applicable paired release and sandbox checks on the
authorized Apple-silicon work Mac. Use no personal OpenAI account on the Mac.
Never silently switch accounts or providers. Local preparation and synthetic
verification should proceed before requesting any new consent. New provider
authorization, spending beyond an existing reviewed budget, unrelated data,
destructive changes, public publication, and protected-production activation are
out of scope. Do not commit or push without authorization.

## Work units and exit evidence

1. **Prove the thin slice of paged disclosure.** Finish the in-progress versioned
   repository capsule and hosted range tool. Show a successful page read from a
   1 MiB synthetic revision, plus denial of an ungranted file, stale revision,
   oversized range, replayed receipt, and cumulative budget overrun. Prove that
   a canary outside the approved span does not reach the request body. Keep old
   capsules and approvals compatible.
2. **Build atomic edits and publication.** Separate staged bytes, patch bytes,
   final bytes, and disclosure. For RW-01 and RW-02 support multiple exact
   output grants and fail the entire batch on stale bases or verification
   failures. Add copy-on-write or transactional preparation so cancellation and
   crashes cannot leave a half-published batch. Verify a limit-driven growth
   decision, a denial at the approved ceiling, and zero changes on a stale edit.
3. **Prove follow-on work.** Hand off only the approved resulting revision and
   provenance to a fresh isolated worker. Verify RW-03 and rerun Hyperfine
   unchanged as a compatibility check.
4. **Add dependency custody and Python Assembly.** These can be designed
   independently of queueing. Verify RW-04 and RW-05 against pinned offline
   dependencies and deterministic acceptance scripts. Keep existing Rust
   Assembly acceptance and all isolation checks passing.
5. **Add account-aware scheduling.** Work can proceed independently of patch
   design. Reserve and release reviewed account slots, distinguish queued from
   dispatched, and verify RW-06 with a deterministic fixture first. Use a live
   authorized route only after checking the bound account and budget.
6. **Freeze and qualify.** Run the six gates and applicable paired-host
   conformance from one source inventory. Record exact package and fixture
   digests, outcomes, limits, missed cases, cleanup, and operator usage.

## Retry and review boundary

Keep failed evidence. Permit one retry after a demonstrated fix to the cause.
Do not replay a one-use approval or an inference request with unsettled usage.
Move to independent work if a hardware or consent gate is unavailable. Leave
that gate BLOCKED until actual evidence arrives. Finish with a source review
covering wire/storage compatibility, exact approvals, migration and rollback,
provider disclosures, crash/cancel/reconnect behavior, and documentation.

## Checkpoint

- Passed earlier on Linux — checkout can stage a 1 MiB reference into two fresh
  guests, a 20 KiB artifact can become a fresh guest’s exact base, and current
  bounded growth rejects over-ceiling outputs. The previous Hyperfine rerun
  passed all three token-budget variants.
- RW-01 paging component verified, but the gate remains open. The Rust loopback
  HTTPS fixture used a 1 MiB approved revision. Captured requests proved that
  neither the visible page nor the unrequested canary appeared in the initial
  request. The next request carried only the verified page. Focused tests
  reject ungranted paths, stale revisions, split UTF-8, oversized ranges,
  substituted/replayed receipts, and cumulative budget overruns. The Linux KVM
  package with source
  `e0e967dca921221b68de014521fbcc2dde03a93d257186cdd2598cb54473f343`
  returned the exact 64-byte page on two fresh guests. Logs are in
  the local evidence bundle. The KVM and loopback HTTPS checks are
  independent evidence, not one live-provider run.
- RW-01/RW-02 patch foundation verified. `src/repository_patch.rs` resolves
  exact write grants and validates the entire set before producing candidates.
  The regression prepares a 1 MiB source edit and a regression-test edit
  together, and rejects a stale second revision, an ungranted path, and an
  over-budget patch. It does not publish a file or update the ledger. This
  does not qualify atomic publication.
- Clippy initially rejected a rehearsal helper stabilized after the declared
  Rust minimum. Replaced it with the existing-compatible UTF-8 boundary check.
- RW-01/RW-02 exact grant and broker increment verified. Repository capsule v5
  keeps read grants separate from write grants. The Director review regression
  persists and reopens five exact input paths with only two writable paths.
  Changing the proposed output revision, using a stale base, swapping a valid
  read-only path into the write set, or supplying a sibling or case-alias path
  does not reuse the original approval. Legacy wire formats remain distinct.
- The compiled patch worker protocol independently prepares a 1 MiB file edit
  and its regression-test edit and returns one digest receipt for both
  candidates. The socket-exchange regression rejects a stale second base,
  a read-only path used as a write, a replayed batch, and legacy replacement
  on the patch session. The current ordinary repository launch and settlement
  deny v5 pending verification/publishing wiring. No patch artifact was
  published and this new broker exchange has not yet run inside KVM.
- The patch ledger regression now stages the exact broker-confirmed v5 batch
  privately, binds a separate verifier approval to its candidate and plan
  digests, and publishes both files in one transaction. The focused tests
  pass, including rollback after an injected publication failure, stale and
  tampered data, crossed verifier approval, failed verification, replay, and
  cancellation. The verifier result was a fixture, not a guest execution.
- The new, separate Rust patch-verifier transfer format round-trips a 1 MiB
  source without changing the legacy format or its limits. No patch has yet
  run through the production guest and verifier together.
- The full release run was not green. The binary suite reported 387 passed,
  16 failed, and 1 ignored. Migration test fixtures hit `table
  repository_patch_candidates already exists` when reopening a database
  staged as an older schema. The focused patch and Assembly tests passed
  in that run. Made the additive v59 setup repeatable for older-version test
  fixtures without changing existing tables. The subsequent locked offline
  Linux release run passed 509 tests with 1 opt-in test ignored.
- The patch verifier preview compiles only explicitly selected Rust paths,
  using candidate bytes for changed files and exact named revisions for
  other selected files. A changed Rust file cannot be omitted. The plan
  binds the whole candidate, staged source and entry, package and compiler
  overlay. Focused tests demonstrate that crossing those inputs invalidates
  the review and unselected source is absent from the stage. Assembly
  receipt readback now uses the trusted frame length, so a guest cannot
  select a larger receipt format on a legacy review.
- Final checks for this increment on Linux x86-64 with Rust 1.96.0 and
  locked dependencies: strict all-targets Clippy passed, the release
  workspace suite passed 511 tests with 1 opt-in test ignored, and the
  limit inventory and whitespace checks passed. The suite includes a
  separate v58 migration fixture with no patch tables and a retained
  preexisting Assignment. No live inference or guest execution ran in this
  increment.
- Managed Assembly now consumes the exact patch-verifier review and persists
  a one-use independent scratch lease in schema 60. The Stage and Run sends
  authorize the current execution, exact lease, and ordered predecessor
  under the same transaction as the bounded write. Run additionally
  requires exact stage readback. Reaped results settle with the whole batch;
  recovery closes only the exact abandoned lease and cannot publish. The
  local supervisor fixture passed for crossed scratch and package, missing
  approval, early or repeated sends, mismatched receipt, cancellation before
  and after Run, an abandoned verifier, a failing test report, and failed
  reap currency. These are not independent Linux guest observations.
- Director shell commands for the verifier preview, exact approval, and
  run are in help and the man manual. They require a previously staged
  candidate. The ordinary v5 patch worker launch is not wired yet. This
  command environment still has no visible `/dev/kvm`.
- Schema 60 verification on Linux x86-64 with Rust 1.96.0 and unchanged
  locked dependencies: 512 workspace release tests passed, 1 opt-in test
  ignored, strict all-targets Clippy passed, and the limits inventory and
  diff checks passed. No inference account was used.
- The Native producer now stages a typed patch only after a managed guest
  completes the broker exchange and is reaped. An abnormal reap, stop, or
  expiry settles without a candidate. The fixture entry is
  `area51 poc repository-patch STATE ASSIGNMENT OFFER`.
- Actual Linux x86-64 KVM component evidence, without inference: on source
  `c65c3588a1fa9be40d22d7dfb12351fad8a7f0ba31a036718e77f62e545188bf`
  and compiler-enabled synthetic package
  `55011fbd4f841be21982ab0dd91365734cba6aa900aa357d013baf0d1a6599fc`,
  separate producer and verifier guests published one batch containing a
  1,048,576-byte Rust source and its 114-byte regression test. A stale second
  base left zero candidate files and zero publications. A fresh verifier
  reported a deliberately failing regression (exit 101), which left two
  quarantined files and zero publications. The positive producer and
  verifier reached broker ready in 64.57 and 569.20 ms and were reaped in
  28.41 and 52.44 ms. Peak sampled VMM RSS was 53,572 and 1,059,856 KiB.
  The archive measured 272,003,387 bytes. Initial fixture intake rejected a
  slash in the named-source identifier; the retry used valid distinct names
  and the same package. Evidence is in the local evidence bundle.
  This proves the credential-free producer/checker path, not one
  model-visible paging-to-publication run.
- `ops/smoke-repository-patch.sh` repeated the same three cases using the
  same frozen package and a fresh install. It also checked that
  publication was zero before verifier approval, the two verifier leases
  differed from their producer leases, and runtime scratch was empty
  afterward. Exit 0. The current worktree release suite separately passed
  513 tests with 1 opt-in ignored. Strict Clippy, limit inventory, script
  syntax, and whitespace checks passed.
- The reviewed inference route now sends v5 Assignments to the managed
  patch producer. A v5 initial request contains read/write grant metadata
  and no source bodies. It offers `read_range` and `prepare_patch`, not
  legacy replacement. Model completion requires the typed broker receipt
  for the exact offered batch. The returned status explicitly distinguishes
  preparation from publication. Legacy reviewed request and framing
  limits remain unchanged. The v5 framing allowance is calculated from the
  reviewed decoded edit ceiling, accounting for nested JSON and bounded
  stream envelope copies.
- Local evidence combines three pinned loopback TLS Responses turns, the
  actual typed guest broker implementation over a Unix socket fixture,
  and the Director ledger. The first request excluded both the 1 MiB
  source's visible and hidden canaries. Only the requested page appeared
  in the second request, neither hidden nor read-only canaries appeared
  in any request, and the exact two-path patch created a private candidate
  without publication. Separate assertions denied a stale second base,
  ungranted write, over-ceiling batch, and a valid broker receipt crossed
  onto another offer. Adaptive framing accepted a nested escaped patch
  above the legacy event limit under a larger reviewed v5 ceiling and
  rejected it under the smaller grant. This increment did not run
  model-directed KVM or a real inference account. The locked offline
  Linux release suite passed 515 tests with 1 opt-in test ignored.
  Strict all-targets Clippy, inventory and whitespace checks passed.
- RW-01/RW-02 model-protocol and hardware component evidence now runs
  together. The frozen Linux x86-64 package
  `43a52e051d98459b31d53841a720bec2056b8209cd72f02b68082ddd1129415c`
  (source `660e832a31c5ca4a7cc35377dec5e6b04850cab11be4a8c555dc88f0c967387d`)
  used the same dispatch function as the reviewed inference route. The
  pinned loopback endpoint asserted zero initial file bodies, exact
  requested page equality, no hidden range or sibling canaries, and
  a preparation receipt explicitly marked unpublished. This is a
  scripted provider, not evidence about a live model or hosted account.
- One invocation of `ops/smoke-repository-patch.sh` exited 0. Actual KVM
  guests (five producers, three independent verifiers) handled the
  1 MiB/two-file case, stale second base, deliberately failed regression,
  five distinct writes (loader, validator, CLI, test, and docs), and
  ungranted sibling. Publications by case were 1, 0, 0, 1, and 0. The
  five-file batch retained five exact digests. Request completions by case
  were 3, 2, 3, 3, and 2. The smoke checked distinct verifier scratch
  leases, no publication before verification, and no residual worker
  directories. No live provider, account store, Mac, or Director chat
  qualification was run. The full release suite passed 515 tests with
  1 opt-in test ignored. Strict Clippy passed.
- Evidence is in the local evidence bundle. This candidate measured
  272,071,649 archive bytes. Positive 1 MiB producer/checker broker-ready
  times were 62.63/546.18 ms and reap times 23.11/52.34 ms, with peak
  sampled VMM RSS of 54,016/1,059,152 KiB. The first launch stopped before
  package install because the smoke script was missing from the inventory.
  The next intake rejected an uppercase named source. The final run used
  the corrected smoke script SHA-256
  `be1a215e59dcae8981f0e84f53817c611c3aa072ef2902e9785576cb18fd5fc4`
  with the same package. Future frozen builds include the smoke in the
  source inventory itself.
- RW-03 same-Cell handoff is implemented. A separate immutable Director
  review binds the source execution, verified batch, path, revision,
  verifier evidence, file hash, and new named source. The exact bytes
  and provenance record commit together. Preexisting targets (even with
  matching bytes), replay, unrelated paths, a different Director, a
  crossed review, and failed or unfinished candidates are denied. The
  named revision itself grants no Assignment access. Schema 61 adds the
  provenance ledger. The man page and shell help document the handoff.
- RW-01 through RW-03 controls passed together on Linux x86-64 with package
  `cd2ed7aaa3b7366e63a8c1fbbaa250be06943a04bf4a070a0a5791657eb6d417`
  and source `913ebbd82cda639b215b0ceeb46e494106ba2c959fe84aa3d6d5fc4647c1352a`.
  The smoke script was included in the frozen source inventory. The
  original worker published the 1 MiB source and regression test at
  revision 2. After both exact handoffs, separately reviewed Assignment
  8316 acknowledged both prior file digests in a distinct worker
  scratch, read the updated value 42, changed it and the test to 43,
  and published both revision 3 files after its own Assembly check.
  The old transcript canary was absent from the follow-on request and
  its scratch started after predecessor cleanup. Each loopback recipient
  used a new host-only random bearer and pinned TLS certificate. The
  worker received neither. Evidence is in the local evidence bundle.
  The package was 272,086,352 bytes. Follow-on worker and verifier
  broker-ready times were 64.79/698.82 ms, with reap times 20.69/74.67 ms
  and peak sampled RSS 49,648/1,055,592 KiB respectively.
- The unchanged legacy Native repository smoke passed on the same
  installation (publish and teardown). Locked offline Linux release
  tests passed 515 with 1 opt-in ignored. Strict Clippy, limit inventory,
  shell syntax and whitespace checks passed. The hosted Hyperfine
  compatibility rerun has not been performed on this candidate. No
  live provider account, Director chat qualification, or Mac run was
  involved. Final gate qualification still requires one integrated
  frozen candidate.
- RW-04 Linux control evidence passed. Repository Assembly now has a
  versioned offline Cargo recipe. The review binds immutable project and
  vendor files in one Cell, the existing lockfile, the exact vendor
  inventory digest, the expected new lockfile digest, and the package
  and compiler overlay. The guest starts with an empty Cargo home,
  generates the lock offline, checks its digest, then runs frozen
  library build/tests. Schema 62 keeps the exact checked lockfile bytes
  in an immutable Director-only result, separately downloadable without
  modifying the checkout.
- On Linux x86-64, package
  `22ffb5e49b1fb2a77974e41ce0f8f1b1e27ce92c1a44a41e8c3c3679522803b4`
  (source `6893b2791d157e83c8bc3ac63e8d1f6d65ea1cf3c2ff270e8a5a9a670126dc55`)
  passed RW-01 through RW-04 control smokes. Cargo 1.96.0's pinned musl
  archive SHA-256 was
  `8e2765c5815437c238b3bd37787398ada85f0cb41482a17f6f792036138387e5`.
  The synthetic dependency moved from 0.1.0 to 0.2.0. Two fresh guests
  produced byte-identical lockfiles with SHA-256
  `4a558a3a448c3da08f5e461f83af56654ab813aa8969f42c8f63758848531fb9`
  and passed their library tests. Missing and tampered bundles failed
  during preview. A separate registry-only dependency case failed
  offline in a guest with observed IPv4/IPv6 route denial, and no
  lockfile was available from that run. Scratch cleanup passed.
- The package measured 291,772,115 bytes. Repeated positive Cargo
  broker-readiness took 582.25 and 604.63 ms. Reap took 53.62 and
  52.48 ms, with peak sampled RSS 1,139,960 and 1,139,152 KiB.
  The original smoke was in the frozen source inventory. The expanded
  repetition/failed-export assertions used the same installed build
  and a separately hashed smoke script
  `da855f75c1536a44e3de1de4ffa3c0235cf57a593dc4017a7a432e27fd634973`.
  Evidence is in the local evidence bundle. The locked offline
  release suite passed 516 tests with 1 opt-in ignored. Strict Clippy,
  script syntax, inventory and diff checks passed. No hosted account,
  Director chat, or Apple-silicon qualification was run.
- RW-05 Linux control evidence passed. Assembly v4 adds the optional
  static CPython 3.13.18 guest and a separately reviewed invocation.
  A review binds the check script, exact published artifact, arguments,
  stdin, expected exit/stdout, installed package and runtime overlay.
  The Director compares bounded output and exit independently of the
  artifact publication record. Legacy single-file publications and
  exact published v5 patch input paths are selectable. The KVM fixture
  exercised legacy published artifacts with a separately reviewed
  Python check script. It verified the 2,000-gram result and rejected
  the 2,200-gram result despite an exit of zero and empty stderr.
  Both publication records remained intact. Guest and producer scratch
  were distinct and teardown removed runtime directories.
- RW-01 through RW-05 control smokes exited 0 on the same Linux x86-64
  package `ec1a5615318ad063c93c0fdac20bbddcbf8468e59cb5b7f116c4366dbcd71006`
  (source `e7be19594d0cdb90bd669becf149d362432963c54e4598c7f4bc12417fe405f2`).
  The package was 317,475,647 bytes. The Python positive and negative
  checks reached broker-ready in 693.18 and 730.26 ms, were reaped in
  54.92 and 48.45 ms, and peaked at 886,836 and 886,732 KiB sampled RSS.
  The pinned x86-64 Python distribution SHA-256 is
  `8d1371b31a52545c079c9fb8a652cfe3dab83936a3bead0cb562dc214b9f38ea`.
- The first Python qualification stopped before Assembly because the
  optional interpreter pushed the full overlay beyond the existing
  768 MiB core cap. A 64 MiB budget restricted to the exact optional
  Python subtree fixed this without widening the core cap, entry limit,
  or VMM RSS cap. Retained failure in the local evidence bundle.
  Passing evidence is in the local evidence bundle. Locked offline
  release tests passed 518 with 1 opt-in ignored. Strict Clippy and
  inventory, shell syntax, and formatting checks passed. These checks
  did not use a live account or qualify the Apple-silicon host. The
  aarch64 distribution was downloaded, matched its pinned SHA-256,
  and contained a statically linked AArch64 ELF. It was not executed.
- RW-06 foundation is implemented in schema 63. A Director can enqueue
  by exact durable recipient approval ID without reading credentials,
  list by reconnecting to the same state, and cancel a pending job.
  The ledger hashes the stable account identity, serializes claims by
  account and FIFO order, and rejects stale or terminal tickets.
  A runner must bind the exact live one-use claim before inferred
  requests can occur. An explicitly requested legacy repository run
  cannot bypass earlier jobs on its account. The Director TUI exposes
  the same operations under `/queue`. These commands do not yet
  automatically start or resume a dispatcher.
- The local regression reopens the ledger with three same-account
  Assignments and one other-account Assignment. It verifies FIFO
  contention, independent account eligibility, crossed Director and
  claim denials, pending cancellation, and replay denial through the
  actual inference journal binder. This is local control evidence,
  not three dispatched jobs through a live or scripted provider. The
  locked offline Linux release suite passed 518 with 1 opt-in ignored.
  Strict Clippy, limits inventory and whitespace checks passed. No new
  guest package, hosted account run, or paired host run was done here.

- RW-06 schema 64 records an immutable, credential-free launch descriptor
  next to the exact account recipient approval. The Director separately
  opts into spending through detached dispatch, either through the CLI
  or `/queue start`. The runner rechecks the installation, Assignment,
  Director, route, budget, review and exact ticket before dispatch.
  `/queue resume` reconnects to previously opted-in work without
  consenting to any new job. Same-account FIFO respects manual entries.
  Account-lock contention leaves work pending rather than consuming the
  ticket. A departed automatic runner's active claim becomes terminal
  only while holding the managed dispatch lock. Its journal is retained,
  and a claimed approval is not retried even if no usage was confirmed.
- The ledger fixture now verifies recovered automatic selection after
  reopening, exact approved descriptor immutability, rollback of opt-in
  without a descriptor, a crossed ticket denial, cancellation before
  dispatch and a deliberately abandoned same-account claim. This is
  ledger and binder evidence, not an end-to-end background provider run.
  Locked offline Linux release tests passed 518 with one opt-in test
  ignored (log retained locally). Strict Clippy,
  formatting, limits inventory generation, and whitespace checks passed.
- Natural Director chat now supports listing, enqueuing, starting, cancelling
  and resuming through typed AREA51 operations. It preserves exact current
  message IDs and explicit billing acknowledgment for newly authorized paid
  dispatch. Slot scheduling is still one-at-a-time per account. The current
  shared credential lock means independent accounts are not promised
  simultaneous hosting. The Director requested discussion of operator
  pools after RW-06, not a pool implementation in this goal.
- The installed RW-06 synthetic Linux KVM smoke passed on source
  `2ef015ade41c8021ace0ab8566907b17663b8c8753e3f9aec337746b3e1deb04`
  and package `e02ce8a4c3139f20cedc067e07e40bd8bff76daed1241934df1d2bbec99a4da4`
  (317,525,774 bytes).
  The scripted local Director submitted three distinct reviewed jobs under
  one simulated account, disconnected, then reconnected while the first
  confirmed provider request was held at a pinned loopback TLS endpoint.
  It observed one active and two pending jobs, cancelled the second in
  ordinary chat, and observed two completed and one cancelled. Two separate
  guest runs made exactly three journaled provider requests each. The
  cancelled job acquired no inference binding, all three terminal tickets
  rejected replay, and no guest runtime state remained. Broker-ready was
  58.47 and 58.19 ms, reaping 14.90 and 15.39 ms, and peak sampled RSS
  52,688 and 52,084 KiB. Evidence in
  the local evidence bundle.
- The first installed smoke is retained in the local evidence bundle. Chat recognized the actions, but the
  detached console action supervisor rejected its persisted command shape.
  The repaired loader recognizes the exact queue argv and validates its
  usage flag. The repeat used newly minted synthetic reviews and did not
  replay any prior request. This smoke exercises the production console,
  queue, claim binder, journals and guest, with a fixture dispatcher and
  disposable account. The live managed-account dispatcher itself did not
  contact a hosted provider in this pass.
- The same frozen source hash was verified remotely on the Apple-silicon
  Mac. macOS reported arm64 and hypervisor availability. Its build was captured in the local evidence bundle. Linux RW-01 through
  RW-05 rerun exited 0 using the exact RW-06 candidate, with gate logs
  `patch.log`, `cargo.log` and `python.log` in the same evidence root.
  The final Linux full release suite passed 519 with one opt-in ignored,
  log retained locally. Strict Clippy and whitespace
  checks passed.
- The Director approved a bounded hosted Linux run in chat. The local
  fingerprint matched the previously reviewed Linux profile and approved
  model `gpt-6.1-sol` at the fixed Responses endpoint. Its expired access
  token refreshed successfully using the existing enrollment. The real
  detached runner waited on the managed account lock while the local
  Director submitted three reviewed jobs and reconnected. Assignment 8623
  was cancelled while pending, with no dispatch timestamp, inference
  binding or request. Assignments 8621 and 8622 dispatched in FIFO order,
  sequentially, and confirmed four requests each (3,539 and 3,480 tokens).
  Both workers ended failed without producing even a quarantined patch.
  None of the eight requests had unsettled usage. Scratch was removed,
  and a replay attempt on each terminal ticket was denied. This is real
  account scheduling evidence, but not two successful hosted deliverables.
  The output did not retain the model tool arguments, so it does not prove
  why the model never reached a valid patch receipt. Evidence is in
  the local evidence bundle.
- Hosted retry preparation used an already supported single-file
  replacement tool rather than asking a general model to compute patch
  byte offsets for the work whose purpose is queue qualification. The
  expected exact output and post-run receipt check are pinned. Fresh
  Assignments 8631–8633 and dry recipient reviews were prepared in
  the local evidence bundle. No retry provider
  calls were made. The earlier consent was for two dispatched jobs,
  not a second hosted attempt. Recreate these previews on the new package
  and obtain approval before running them.
- Apple-silicon package `307a517c72cad34c433d005fc8df119de28bc382e0ea49d9f34151f043d888a1`
  (346,325,673 bytes) matched the earlier frozen source and passed real
  App Sandbox and Native conformance. The sandbox probe denied host file
  access, verified an authenticated broker round trip (663.79 µs), and
  rejected a helper without that sandbox. The first workflow harness used
  state under the checkout and was correctly denied. The relocated state
  reached two real limits. Reviewed repository Native watchdog roots are
  deliberately Linux-only. The portable Mac Assembly runtime refused its
  pinned aarch64-musl core overlay at 808,714,249 bytes against a 768 MiB
  byte limit. The optional Python subtree was independently within its
  64 MiB bound at 59,470,840 bytes. No personal or work provider account
  was used on the Mac.
- Fixed the Mac overlay admission limit at a measured 776 MiB for Apple
  silicon only. The 768 MiB x86_64 limit, Python byte bound, signature,
  entry, guest memory and VMM RSS bounds are unchanged. Improved the byte
  denial diagnostic. New source candidate
  `100f8dfea47acad676c8b96918323f9eec85a52cad298772ae4a2c8550cc27bc`
  is rebuilding. The archived evidence records the Linux and Mac package checks, installed
  checks, and Linux strict Clippy and release tests.
- All six synthetic Linux checks passed again on the new source and
  verified package `2c971b18caea452de776eddf7c67d7927e1efcba43397da51571ae098f9b976a`
  (317,522,129 bytes). The release suite passed 519 with one opt-in
  skipped, and strict Clippy passed. The local evidence bundle records the results. The Mac installed package
  `d6790fcea8de03d15c73319e0cf5a897d2cce3219df9f3f81a62f7023e41d28a`
  (346,325,660 bytes) matches that source. Mac App Sandbox and RW-04
  passed with the measured limit fix. Mac RW-05 and the final Native
  conformance were still pending at this checkpoint.
- The fresh synthetic replacement fixture now has exact recipient
  previews bound to the new package in
  the local evidence bundle. Local status reported
  the same credential current. The user has been asked for one bounded
  retry of two new jobs (4 requests and an 8,192-token local threshold per
  job) with the third cancelled before dispatch. No new authorization
  or billing attempt has occurred since the previous approved run.

## Final qualification and handoff

All six workflows ran on Linux KVM from source
`100f8dfea47acad676c8b96918323f9eec85a52cad298772ae4a2c8550cc27bc`
with Rust 1.96.0, libkrun 1.19.8 and libkrunfw 5.6.2. The installed
synthetic Linux archive was
`2c971b18caea452de776eddf7c67d7927e1efcba43397da51571ae098f9b976a`.

| Gate | Evidence from the frozen candidate | Verdict |
|---|---|---|
| RW-01 | Case 8311 staged a 1,048,576-byte source plus the test, disclosed only a 23-byte source page to the pinned recipient, and published both paths after independent tests. Stale case 8312 had no candidate or publication. Case 8313 kept an invalid test change quarantined. | PASS |
| RW-02 | Case 8314's five granted outputs moved together after the independent test. Case 8315 offered an ungranted sibling and published nothing. Neither sibling nor hidden canaries entered model requests. | PASS |
| RW-03 | Case 8316 used the exact two published revisions from 8311 in a separate guest, disclosed a 21-byte page, and published only after its own tests. Producer scratch was already removed, prior-transcript canary was absent, and the loopback credential was fresh. | PASS |
| RW-04 | The reviewed vendored dependency produced a 0.2.0 lockfile and passed offline build and tests in Assembly. Missing and altered dependency paths could not use the network. Apple-silicon Assembly also passed. | PASS |
| RW-05 | A separate Python Assembly distinguished the verified 2,000-gram result from a published 2,200-gram result. Both scripts exited zero and the wrong result still failed verification. Apple-silicon Assembly returned the same verdicts. | PASS |
| RW-06 | A local Director chat submitted three approved jobs, reconnected under account-lock contention, cancelled one, resumed, and reported the final queue. In the real managed OpenAI retry, 8631 and 8632 ran serially and each published the exact replacement after two confirmed requests and 1,228 tokens. Assignment 8633 was cancelled before any binding or request, and all terminal tickets rejected replay. The pinned TLS run independently observed six confirmed requests and isolated worker teardown. | PASS |

The Apple-silicon archive `d6790fcea8de03d15c73319e0cf5a897d2cce3219df9f3f81a62f7023e41d28a`
used the identical source inventory. Real App Sandbox, Native conformance,
offline Cargo and Python Assembly passed. Native conformance included
host/sibling/credential and communication checks, crash recovery, and VMM
reaping by the RSS watchdog. This is not evidence of the Linux-only reviewed
repository Native watchdog path on macOS. No account or hosted provider was
used on the Mac. The Linux suite had 519 passing tests, one opt-in skip, and
strict Clippy passed.

Hyperfine's previous public source and the exact three previously reviewed
output pairs were staged again. The final installed AREA51 build reproduced
all six publications in isolated guests. All three unchanged headless
acceptance tests passed for each output pair in a network-disabled harness.
This final compatibility replay made no provider calls. Historical evidence
for the three budget modes remains separate from it.

Measurements are in `workflow-measurements.json`. The RW-01 patch was 65
decoded edit bytes and RW-02 was 598 across five paths. The six positive
and negative synthetic scenarios measured 386 to 1,048,690 staged bytes
and 21 to 23 source-content bytes actually sent per scenario, excluding
reviewed metadata. The hosted jobs waited approximately 1 and 5 seconds
at the ledger's whole-second resolution. The six historical Hyperfine
replacement outputs had a 3,868.5-byte median and a 5,594-byte nearest-rank
p95 and maximum. These are fixture baselines, not general repository
percentiles.

The source review checked exact immutable recertification of assignment,
package, account and request, v58 migration and canonical old review
preservation, stale-base all-or-nothing behavior, separate publication and
verification, and queue recovery that makes an abandoned claim terminal
without resending its request. Migration rolls back if the exact
authorization transaction fails. Back up before upgrading a real local
catalog. An old executable is not a supported downgrade from the new
schema. Neither an invalid fixture nor the earlier four-request hosted
failures is counted toward a passing deliverable.

### Operator entry points

- Build with `./build.sh --assembly-python --package`. This is a synthetic
  package, not authorization to enable protected production.
- On Linux, start with the [reviewed checkout workflow](../OPERATOR_RUNBOOK.md)
  and use exact Assignment and recipient previews. Use the installed
  `man area51` repository and Assembly sections for the commands. Review
  results before applying any change to your checkout.
- For a hosted queue, reuse the same state when reconnecting. Ask the
  local Director assistant to show the queue, dispatch a specific reviewed
  recipient approval with explicit usage acknowledgment, cancel a
  pending **job** ID, or resume already authorized dispatches. The
  approval ID is not the queue job ID. Preserve the selected account,
  model, and local budgets. A claimed ticket is never retried in place.
- To repeat the credential-free Linux checks, use
  `ops/smoke-repository-patch.sh`,
  `ops/smoke-offline-cargo.sh`, `ops/smoke-python-assembly.sh`, and
  `python3 -I ops/smoke-repository-queue.py` against the same build.
  The hosted check requires a separate approved account and recipient
  budget. No provider fallback is enabled.

Private evidence is retained in the local evidence bundle.
The verified `qualification.sha256` manifest has SHA-256
`b0ea7cca8effd7e95ef67e5fe88168d89e28ad6ffdf3ed99aeba0e753e8042b4`.
No commit, push, protected activation, or pool implementation was made.
