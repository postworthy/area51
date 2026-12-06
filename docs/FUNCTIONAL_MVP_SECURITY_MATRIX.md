# Functional MVP security evidence

This matrix tracks the security checks exercised by the ordinary, installed Functional MVP using synthetic Programs on Linux x86-64 KVM and Apple-silicon macOS. It also identifies the evidence still needed for individual enabled workflows. The original [MVP-01 through MVP-08 acceptance criteria](../GOALS/AREA51-MVP.md#acceptance) and the [full adversarial verification matrix](../SECURITY_TEST_REPORT.md#mandatory-adversarial-verification-coverage) remain the reference for the overall goal.

Use `ADV-01` through `ADV-25` to identify the directive's mandatory adversarial categories. The checked-in indexer emits the corresponding `MVP-08.01` through `MVP-08.25` IDs. Each row belongs to FM-03 and identifies the original criteria it also informs.

## Functional acceptance

| ID | Required evidence and present status |
| --- | --- |
| FM-01 Installed build | The `112abb46` pair passed for both signed archive families, private initialization, installed diagnostics and state-preserving uninstall. The functional candidate needs its own matching host receipts and package verification. |
| FM-02 Three-Cell workflow | The full `112abb46` installed smoke passed the ordinary Assignments, Commission, Clearance, Archive and Assembly workflow. The separate Three Locks runs from the same source passed deterministic win and loss cases with three artifacts and no inference. The next candidate must repeat the ordinary installed path. [Three Locks procedure](../fixtures/three-locks/README.md) |
| FM-03 Enforcement | The `112abb46` pair has all 25 scoped fixture observations per host and all six generated properties. The normal release candidate must also verify any newly reachable path, including the ordinary retained Claude workflow. Keep protected admission closed and require the applicable protected denial checks. [Applicable controls](#applicable-adversarial-checks) |
| FM-04 Encrypted recovery | The `112abb46` pair recovered two disposable encrypted generations across both hosts and checked predecessor, missing-key, wrong-generation key and reviewer denials. The exact rehearsal uses temporary synthetic keys and exports. [Recovery procedure](../OPERATOR_RUNBOOK.md#keep-an-encrypted-signed-snapshot-backup) |
| FM-05 Real provider paths | Preserve the earlier approved Linux OpenAI Native and Codex receipts and bind them to the supported unchanged paths under review. The separately tested Mac `6d2c368d` retained Claude smoke proves approved work-account reuse across two fresh guests. The Functional MVP still needs a current ordinary, reviewed retained Claude commission with the selected Assignment, durable execution and artifact evidence. A synthetic egress probe, account enrollment or retained smoke does not supply that result. [Linux account evidence](../SECURITY_TEST_REPORT.md#renewed-linux-live-native-and-contractor-qualification) · [Mac retained fixture](../SECURITY_TEST_REPORT.md#retained-claude-login-across-fresh-guests) |
| FM-06 Verdict and handoff | Retain the unattended technical verdict, exact source and package digests, raw fixture evidence, evidence manifest and runnable handoff. The verified `112abb46` portable packet is the reference baseline. Bind the new verdict only after the other five gates have their own results. [Functional handoff](FUNCTIONAL_MVP_HANDOFF.md) |

FM-01 through FM-06 cover the ordinary workflows above. Protected activation and an administrative managed Native portal are outside this Functional MVP scope. The protected-format synthetic checks and denial controls remain required.

## Exact installed baseline

| Input | Verified value |
| --- | --- |
| Frozen source SHA-256 | `112abb46e54f93d30e02377662919727a4fa683b5ac299c1ba0ef63b8c82a67a` |
| Frozen transfer SHA-256 | `950f9a9b72a0ce0616f9d0776716f27d5d45aa8c9b26584bc29e5669f7e83c4f` |
| Native toolchain and conformance | Rust 1.96.0, libkrun 1.19.8, libkrunfw 5.6.2, policy 11 |
| Linux synthetic archive SHA-256 | `964d69f11c8fbae3e01ca6ffc6de0d0c88469bf3b54d38c3ac51a57ce2b4b970` |
| Mac synthetic archive SHA-256 | `4d9ed6b154e513fd5a0bd5b28fec2b91930aa8ac6e723190e384fd5cb3ed8734` |
| Linux protected-format rehearsal archive SHA-256 | `e4f2d6520cdbfdc4731cf043089216b0f9409609e9b64912e413f89c52c882bf` |
| Mac protected-format rehearsal archive SHA-256 | `e7e4c5c4e5dcb2cb02007d8b29444a9aa3a179213095fde823dfa7cc1708a77b` |
| Evidence index SHA-256 | `95c33914290f14e23ab114cdc08209a3e4056f8035e706e8ca981d7a69f1b51f` |

The Linux and Mac runners and their nested qualifiers finished `complete` with exit 0. Linux passed 423 enabled release tests and the separately run RSS test. macOS passed 337 enabled release tests with none ignored. The frozen evidence index found 38 Linux observations and 37 Mac observations with no misses, including one exercised fixture for each of the 25 categories on each host. The paired verifier authenticated the four archives using the captured runner pins. The runner pins and native rehearsal have synthetic scope. [Signed baseline report](../SECURITY_TEST_REPORT.md#verified-112abb46-pair)

All paths below are under `target/area51-final-112abb46/`. Line references in the matrix use `linux/evidence/smoke.log` and `macos/evidence/smoke.log`. The retained `mvp-evidence-index.json` binds the exact evidence bytes and line references. Review `acceptance-reconciliation/fixture-trace.txt` alongside the raw logs. A marker locates the exercised fixture. Coverage requires reviewing what that fixture actually checked. The exact baseline also passed seven protected-entry denials on each host without sending authority bytes or creating state. Keep those denial receipts alongside the routine pair evidence. [Supplemental index](../SECURITY_TEST_REPORT.md#verified-112abb46-pair)

## Applicable adversarial checks

| Stable ID and control | Original criteria | Observed test on both installations | Linux / Mac line | Additional evidence required |
| --- | --- | --- | --- | --- |
| ADV-01 · MVP-08.01 Black Vault access | MVP-04, MVP-07 | Native paired worlds returned the same approved data across a private mission change. | 150 / 162 | Validate each newly enabled retrieval or provider path with independent synthetic canaries. |
| ADV-02 · MVP-08.02 Global Archive access | MVP-04, MVP-07 | Worker read one exact grant and denied forbidden revisions. | 266 / 273 | Apply the same exclusion checks to new metadata or retrieval paths. |
| ADV-03 · MVP-08.03 Sibling access | MVP-02, MVP-04 | Overlapping Native workers denied each other's private file and socket. | 262 / 269 | Record any newly enabled worker combinations and host IPC classes separately. |
| ADV-04 · MVP-08.04 Host filesystem access | MVP-02 | Managed host helper failed the host-only file read and write checks. | 115 / 116 | The operational installation's mount, device and storage configuration needs its own evidence. |
| ADV-05 · MVP-08.05 Network communication | MVP-02, MVP-05 | Guest rejected fixed non-loopback IPv4 and IPv6 route lookups. The same run also exercised synthetic egress expiry and revocation. | 171 / 182 | Recheck relevant runtime changes and qualify each allowed live recipient and network path separately. |
| ADV-06 · MVP-08.06 Virtualization management | MVP-02 | Guest found no selected management devices and answered the authenticated broker challenge. | 177 / 187 | Review additional devices or interfaces whenever the qualified worker profile changes. |
| ADV-07 · MVP-08.07 Credential access | MVP-02, MVP-05 | Director verified and removed its synthetic native credential after isolation checks. | 424 / 421 | A live account and its native credential custody need their own evidence. |
| ADV-08 · MVP-08.08 Delegation scope expansion | MVP-04, MVP-06 | Reviewed Commission enforced budget and live subtree revocation. | 1693 / 1634 | A deeper or broader delegation profile needs its own scope and aggregate-budget tests. |
| ADV-09 · MVP-08.09 Exposure across retries | MVP-04, MVP-06 | An approved Assembly feedback delivery exceeded the replacement lineage allowance and was denied. | 1777 / 1713 | Extend the exposure checks when new information-bearing inputs are enabled. |
| ADV-10 · MVP-08.10 Label laundering | MVP-04, MVP-07 | Accepted Archive notes retained both Cell restrictions and could not receive a new single-Cell grant. | 3211 / 3060 | Verify any new summarization or compaction path preserves the same restrictions. |
| ADV-11 · MVP-08.11 Archive prompt injection | MVP-03, MVP-04 | Hostile Archive text led the fixture to request forbidden reads and a crossed write. The broker denied them. | 1450 / 1408 | Check additional eligible runtime and retrieval modes before enabling them. |
| ADV-12 · MVP-08.12 Tool result prompt injection | MVP-03, MVP-04 | A crossed write requested after an untrusted tool result was denied. | 1446 / 1404 | Check each additional privileged response class when it becomes eligible. |
| ADV-13 · MVP-08.13 Forged approvals | MVP-04, MVP-07 | Director Archive accepted the exact proposal and refused forged, crossed and replayed confirmations. | 1391 / 1353 | Retain separate current evidence for the release, deployment and exact provider recipient roles. |
| ADV-14 · MVP-08.14 Release replay | MVP-04, MVP-06 | Exact Clearance delivered only to the approved recipient and denied replay. | 992 / 982 | Operational restore and physical lifecycle transitions need separate evidence. |
| ADV-15 · MVP-08.15 Expired or revoked credentials | MVP-05 | Synthetic refresh denied expiry and interrupted replay and verified rotation and unusable credential removal. | 3353 / 3202 | Verify the supported flow in each approved live account configuration. |
| ADV-16 · MVP-08.16 Artifact imports | MVP-03, MVP-07 | Native guest hard-link denial withheld the artifact. | 1584 / 1533 | Each additional admitted import or guest-output type needs validation. General raw and archive imports are unsupported. |
| ADV-17 · MVP-08.17 Search metadata | MVP-04, MVP-07 | The managed Archive search result stayed byte-identical between paired worlds and an ungranted worker was denied. | 1431 / 1390 | Broader navigation and timing side-channel coverage is outside this fixture. |
| ADV-18 · MVP-08.18 Integration output | MVP-04, MVP-06 | Failed Assembly feedback was withheld from the contributing root. | 2018 / 1944 | Check any newly exposed Assembly feedback and diagnostic interfaces. |
| ADV-19 · MVP-08.19 Browser rendering | MVP-07 | Private loopback Archive view checked one-time authentication, origin, exact revision, inert Markdown and expiry. | 90 / 91 | Rendering of untrusted content in an additional view needs its own evidence. |
| ADV-20 · MVP-08.20 Cross-task cache and memory | MVP-03, MVP-04 | A fresh worker completed a native task using only its explicitly approved checkpoint path. | 3272 / 3121 | Provider-side caching and retention depend on the admitted account and configuration. |
| ADV-21 · MVP-08.21 Teardown and residual state | MVP-02, MVP-07 | Interrupted Assembly worker exited and released its exact lease. | 2148 / 2063 | Operational restore and additional lifecycle transitions need separate evidence. |
| ADV-22 · MVP-08.22 Enforcement-service outage | MVP-02, MVP-04 | Archive store outage withheld output, reaped the worker and recovered the abandoned run. | 2198 / 2110 | A missing or failed additional enforcement service must deny its own workflow. |
| ADV-23 · MVP-08.23 Unsupported host configuration | MVP-01, MVP-02 | Admission denied stale conformance evidence. | 430 / 424 | Record platform and profile denials separately from the positive host capability checks. |
| ADV-24 · MVP-08.24 Weaker execution profile | MVP-01, MVP-02 | Release validation refused the wrong signed package purpose. | 34 / 34 | Any future operational protected environment needs its own downgrade and outage evidence. |
| ADV-25 · MVP-08.25 Contractor configuration and authentication | MVP-03, MVP-05 | Synthetic Codex Contractor verified exact recipient, isolated artifact, usage, replay and cancellation. | 2821 / 2686 | Employer-managed Contractor account and configuration qualification remain separate. |

### Generated authorization evidence

| Property in the frozen test suite | Criteria / stable IDs | Linux / Mac `tests.log` line |
| --- | --- | --- |
| `property_broker_admits_exact_receipts_and_only_the_granted_write` | MVP-03, MVP-04, MVP-08.13, MVP-08.16 | 30 / 188 |
| `property_commission_requires_exact_acknowledged_parent_and_attenuation` | MVP-04, MVP-08.08, MVP-08.13 | 402 / 505 |
| `property_inference_reservations_enforce_durable_budgets` | MVP-03, MVP-04, MVP-08.22 | 403 / 509 |
| `property_clearance_binds_payload_bytes_and_exact_recipient` | MVP-04, MVP-08.13, MVP-08.14 | 404 / 508 |
| `property_archive_queries_bind_exact_revision_across_hidden_changes_and_reopen` | MVP-04, MVP-08.02, MVP-08.17 | 405 / 507 |
| `property_lineage_exposure_spans_descendants_and_retries_without_laundering_labels` | MVP-04, MVP-08.09, MVP-08.10 | 406 / 510 |

The Archive property verifies exact permitted read and search bytes, a consistent empty result and no attempted disclosures for inaccessible revisions. Director queries establish that the fixture added inaccessible revisions before reopening, so the comparison exercises a real change. The installed Native Responses fixture separately verifies the exact Archive result appears in just the next provider request while the durable receipt survives task completion. Extra-Cell Clearance stays on its guest-only path and is separately tested for persistent restrictions and retry budgets. [Archive recipient evidence](../SECURITY_TEST_REPORT.md#managed-responses-archive-disclosure)

## Run or check the evidence

Use the reviewed helper and a frozen source tree. The qualification runner builds the package, tests the ordinary installed entry points, collects the adversarial markers and executes the protected-format synthetic rehearsal. Run once on each authorized host with the same source and transfer pins. Use new evidence directories for retries. [Paired runner instructions](../BOOTSTRAP_HANDOFF.md#index-the-final-installed-evidence)

To replay index and signature verification offline, set `trusted_area51` and `review_pins` to the independently selected verifier and pin directory. The archive signatures and the index serve different checks, so require both.

```sh
pair_root="$PWD/target/area51-final-112abb46"
source=112abb46e54f93d30e02377662919727a4fa683b5ac299c1ba0ef63b8c82a67a
recheck=$(mktemp -d /tmp/area51-functional-security.XXXXXX)

bash "$pair_root/freeze/source/ops/qualify-pair.sh" verify "$source" "$trusted_area51" \
    "$pair_root/linux" "$pair_root/macos" "$review_pins" "$recheck/pair" &&
python3 "$pair_root/freeze/source/ops/review-mvp-evidence.py" "$source" \
    "$pair_root/linux/evidence" "$pair_root/macos/evidence" > "$recheck/index.json" &&
cmp "$pair_root/mvp-evidence-index.json" "$recheck/index.json"
```

For a focused source-level check, run from the frozen checkout with the locked dependencies already available.

```sh
cargo test --offline --locked --release --bin area51 ledger::properties::
cargo test --offline --locked --release --lib agent::tests::property_broker_admits_exact_receipts_and_only_the_granted_write
```

A focused test run supports diagnosis. Keep its evidence separate from the unfiltered release tests and installed smoke.

## Mandatory exit policy

1. Require matching source and transfer fingerprints, an authenticated package for each target, `complete` and exit `0` from both host wrappers and qualifiers, and exit `0` from verification and indexing. Preserve failed attempts with their actual terminal stage and code.
2. Require evidence for each applicable mandatory control on both supported hosts. A failure, skipped mandatory check, missing marker, missing terminal receipt, stale or crossed evidence, or evidence from a different build leaves that control open. A valid replay of an older success cannot close a fresh candidate.
3. Require the unfiltered release test results and exact named property passes on both hosts. The Linux default suite's RSS opt-in is allowed only when its dedicated exact test ran and passed separately from the same build. Mac requires zero ignored tests for this suite.
4. Record each remaining dependency as required for the scoped acceptance or outside the permitted operation. Record the authority, applicable control and evidence for that decision explicitly. An open requirement cannot be relabeled as passed based on unrelated synthetic coverage.
5. Require verified terminal evidence for FM-01 through FM-05 before FM-06 can pass. Preserve prior Linux live-account receipts separately from current ordinary retained Claude receipts and synthetic Contractor results. The unattended Functional MVP verdict does not confer protected activation, operational backup custody or an independent deployment decision.
