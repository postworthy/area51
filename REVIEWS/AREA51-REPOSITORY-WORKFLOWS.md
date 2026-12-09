# AREA51 repository workflows change review

Decision — Ready for a local commit on the Director's instruction. No push,
release, installation change, or protected activation is authorized here.

## Reviewed scope

Base commit `2da69f0`. The change adds reviewed repository edits, handoffs,
offline and Python Assembly, and durable Director queueing and chat operations.
The package source inventory is
`100f8dfea47acad676c8b96918323f9eec85a52cad298772ae4a2c8550cc27bc`.
The acceptance rationale, gate-by-gate evidence, and operator handoff are in
[the completed goal](../GOALS/AREA51-REPOSITORY-WORKFLOWS.md#final-qualification-and-handoff).

## Verification

- All six Linux workflow gates passed on one frozen package, including the
  real managed-account queue retry with two published jobs and zero requests
  for the cancelled job.
- The paired Mac package from the same reviewed source passed Native
  conformance, App Sandbox, and both Assembly checks. Linux-only reviewed
  Native repository execution was not represented as working on macOS.
- Strict Linux Clippy passed. The locked offline release suite passed 519
  tests with one opt-in skip. The final source inventory, evidence manifest,
  whitespace check, and limit inventory reverified.
- The changed text passed checks for private keys, provider credentials,
  bearer tokens, credential-bearing URLs, and known private operator
  identifiers. Raw evidence, credentials, scratch databases, and packages
  are outside the commit.

## Compatibility and recovery

The suite verifies an older repository ledger migrates without changing
existing approval bytes. Back up state before migration. Rollback means
restoring the matching pre-upgrade executable and state backup together.
Do not reuse an older executable with a migrated ledger. After a hosted
process loss, inspect the durable queue and provider usage journal. Do not
replay a claimed approval or one with unsettled usage.

Queueing is serial for a single account, and the current shared account lock
also limits cross-account scheduling. Execution slots are a new design topic,
not a feature or release claim of this change.
