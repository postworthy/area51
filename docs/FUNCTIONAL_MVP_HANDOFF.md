# AREA51 Functional MVP handoff

The Functional MVP passed on Linux x86-64 and Apple silicon at source `b702ead41dd3177df5b8fb767f03b291ab0c482b89ff3b370e7fa6f74cfc9ff1`. The operator can open a private Director workspace, review bounded Assignments, and exercise isolated execution, controlled exchange, and Assembly. The installed qualification used disposable state and synthetic inference. The final live check also completed one ordinary reviewed Assignment with the retained work Claude account on the Mac.

Use this handoff for a first session on a small, non-sensitive repository. The [Linux manual](man/man1/area51.1) and [operator runbook](../OPERATOR_RUNBOOK.md) describe the command surface. The [original MVP goal](../GOALS/AREA51-MVP.md#acceptance) tracks the additional acceptance criteria and the work still open.

## Functional acceptance

| Gate | Evidence for an accepting result |
| --- | --- |
| FM-01 Installed build | Both hosts finish the same frozen source. Verify installed payloads, both signed archive families, fresh initialization, and state-preserving uninstall. Retain both wrapper and qualifier outcomes. |
| FM-02 Three-Cell workflow | The normal synthetic Director flow reviews capsules for three separate Cells, commissions isolated Native workers and the scoped child, records controlled Clearance, artifacts and Archive proposals, then runs deterministic Assembly and verifies teardown. |
| FM-03 Enforcement | Verify the scenario-specific isolation and denial checks for every reachable feature in this functional surface. Record the exact exercised paths, failed or skipped mandatory checks, and the boundaries that were outside this run. |
| FM-04 Recovery | Recover exact knowledge from a private encrypted synthetic backup. Check failed substitutions and cleanup. Use disposable ciphertext, keys, and outputs. |
| FM-05 Real provider paths | Bind the prior approved Linux OpenAI Native and Codex evidence to the unchanged supported paths. Separately verify a current ordinary, reviewed retained Claude Assignment with the approved work organization on the Mac. |
| FM-06 Verdict and handoff | Produce a durable result tied to the source and archive digests, exercised checks, and evidence paths. Preserve per-attempt failures and scope exclusions. An unattended result is the Functional MVP's technical verdict. |

All six gates passed in `target/fm-release-b702ead41d/result.json`. The signed pair used one frozen source and four verified archives. The evidence checksum manifest verified all 188 entries. Mac work Claude Assignment `202612066`, execution `1`, completed and produced the exact expected artifact. No new login, personal OpenAI account on the Mac, or provider fallback was used. Earlier Linux OpenAI live evidence covers the unchanged Native and Codex paths.

| Exact installed measurement | Linux x86-64 | Apple silicon |
| --- | ---: | ---: |
| Release tests | 473 plus 1 separately run RSS test | 395 |
| Synthetic installed smoke | 328.62 seconds | 1160.09 seconds |
| Protected-format Native rehearsal | 0.74 seconds | 6.21 seconds |

The protected-format rehearsal grants no protected deployment authority. The retained Claude route qualifies a reviewed, single-file synthetic coding Assignment, not arbitrary repositories or confidential workloads.

## Run the paired qualification

Run the coordinator from the reviewed checkout on the authorized Linux x86-64 host with KVM access and the build prerequisites. It uses the configured Apple-silicon qualification host and its approved checkout. The account-free pair builds and verifies the same frozen source on both hosts. The underlying qualifier performs temporary signed installation and runs the installed smoke. Keep both hosts available for the duration. [Build prerequisites](../INSTALLATION.md)

```bash
run="$PWD/target/functional-mvp-review"
source_pin=$(bash ops/package-synthetic.sh source-id)
bash ops/functional-mvp.sh run "$run" --source-sha256 "$source_pin" \
  --mac-ssh-host "$approved_mac_ssh_host" --mac-ssh-port "$approved_mac_ssh_port" \
  --approved-work-claude-org "$approved_org_uuid" \
  --mac-claude-assignment "$fresh_synthetic_assignment_id"
```

Choose a new run directory. Set `approved_mac_ssh_host` to the approved Mac's `user@hostname` or local SSH alias. Set `approved_mac_ssh_port` to its SSH port, or omit the port flag to use port 22. Keep the destination and account identifiers in local configuration. Set `approved_org_uuid` and `fresh_synthetic_assignment_id` to the approved work organization and an unused numerical Assignment ID. The coordinator waits for the signed pair before validating the exact synthetic review and dispatching once. Omitting both Claude options runs only the account-free pair. The default allows two recorded account-free attempts per host. Use `--max-attempts 1` through `3` to set that bound. Optional cache seeds are `--linux-cache PATH` for an existing Linux directory and `--mac-cache target/...` for a canonical path within the approved Mac checkout. Preserve the run directory when it records a failure. From a separate shell, inspect the recorded state or resume against the same run with the same coordinator:

```bash
bash ops/functional-mvp.sh status "$run"
bash ops/functional-mvp.sh resume "$run"
```

The coordinator collects only the allowed evidence from the approved checkout. It verifies the selected archives with captured synthetic runner pins. Its installed phase also verifies the separate repository Native, Three Locks, and encrypted backup fixtures before uninstall. Review `result.json`, `HANDOFF.md`, `pair/host-outcomes.tsv`, and `evidence.sha256` under the run directory. Use the source and archive digests to identify the attempt.

From the Linux coordinator, verify the retained evidence after the manifest appears:

```bash
(cd "$run" && sha256sum -c evidence.sha256)
```

The final technical verdict is `PASS` (exit 0), `FAIL` (exit 1), or `BLOCKED` (exit 2). `status` prints the recorded JSON and can return zero while a gate is still open. A successful account-free pair can leave FM-05 and FM-06 blocked until the live evidence is attached. An absent result, or a result with a failed, skipped, or pending mandatory check, leaves the corresponding gate open.

## Open a first-use Director session

Use the executable from your verified installation. On the authorized Linux host, a private, verified first-use installation from the `b702ead41d` candidate is available under `target/fm-release-b702ead41d/first-use/linux`. It was restored from the authenticated archive, its manifest matched the signed handoff, and `--version` reported the reviewed source. This is a synthetic installation with protected operation disabled.

```bash
a51="$PWD/target/fm-release-b702ead41d/first-use/linux/area51"
umask 077
workspace=$(mktemp -d /tmp/area51-first-use.XXXXXX)
state="$workspace/state"
"$a51" --version
"$a51" doctor --managed native
"$a51" init "$state"
"$a51" director console "$state"
```

Keep permanent Director state in a private directory outside the checkout and installation. A diagnostic checks the installed profile and host prerequisites. The installed smoke provides guest boot and workflow evidence. The console can open without an inference account or an active worker. On Linux, read the installed manual with `man -M "$prefix/share/man" area51`, where `prefix` is the package installation directory. From the source checkout, use `man -l docs/man/man1/area51.1`.

For the original work Mac, the exact launch path is recorded in the ignored `target/fm-release-b702ead41d/LOCAL-LAUNCH.md` alongside the final evidence. Substitute the executable from your verified installation for `a51` above to open a new Director workspace. A retained work account remains bound to its existing AREA51 state and is not copied into a new workspace.

## Work through the reviewed repository example

1. Select the installed synthetic runtime and start with the [Three Locks fixture](../fixtures/three-locks/README.md). Keep the private seed, expected transcripts, and reference replacements with the Director. Give each of the three Cells only its documented inputs.
2. Preview and approve the exact file selection and Assignment. The checkout workflow supports up to four UTF-8 inputs, 4 KiB each and 8 KiB total, and a single reviewed replacement for an existing UTF-8 file. Use the execution ID, rather than the Assignment ID, to inspect the resulting patch and its expected base.
3. Run the separate Commission and one-use Clearance checks where needed. Then approve deterministic Assembly over the exact three component artifacts. The Director's transcript cases compare expected stdout bytes and exit status against an independent execution and require empty stderr.
4. Review the proposed changes and apply them through your usual source-control process. The reviewed patch command renders the replacement. The Operations Log records the producing execution and its disclosures. [Exact commands and review fields](../OPERATOR_RUNBOOK.md#run-a-reviewed-repository-assignment-on-linux)

For the account-free exercise, use the Director-held reference replacements and the [Three Locks controls driver](../ops/smoke-three-locks-controls.sh). Its input contract requires the absolute path to the installed executable, a new absolute pilot directory outside the checkout, and the absolute path to a Director-trusted reference checkout. The reference checkout contains completed component files. The repository's starter fixture contains the inputs the workers receive. A synthetic pass exercises the execution and review boundaries and expected outputs using those fixed references.

## Check encrypted recovery without accounts

The [functional backup fixture](../ops/smoke-functional-backup.sh) takes the absolute path to the verified installed executable, its expected SHA-256, and a new evidence directory. Authenticate the release before starting. The fixture checks the executable against the supplied digest and its installed inventory entry before using the CLI.

```bash
bash ops/smoke-functional-backup.sh "$a51" "$expected_cli_sha256" "$backup_evidence"
```

The fixture creates two synthetic generations, verifies the selected knowledge and provenance, records denied substitutions, and removes disposable state, plaintext, ciphertext, and keys. Retain its status, log and evidence manifest. The exercise verifies recoverability. Operational backup ownership and retention are separate. [Backup and recovery commands](../OPERATOR_RUNBOOK.md#keep-an-encrypted-signed-snapshot-backup)

## Review the live provider evidence separately

The existing authorized Linux OpenAI subscription runs completed fixed Native Assignment 106 and Codex Contractor Assignment 107. The `9a43ce12` installed repeat verified two confirmed Native requests with 578 tokens and one confirmed Codex request with 140 tokens, exact artifacts, and the reviewed recipient. This is a record for those supported paths and that Linux profile. It establishes neither access to a different workspace nor a new enrollment. [Exact prior Linux run](../SECURITY_TEST_REPORT.md#installed-linux-repeat-on-9a43ce12)

Recheck the historical observations without opening an account. Supply a trusted current verifier and the retained historical evidence and public pins. The validator verifies the archived package and binds each route to the recorded usage, operation events, and artifact digest.

```bash
python3 -I ops/functional-live-evidence.py verify-historical-linux \
  "$trusted_a51" \
  target/fork-mvp-9a43ce12-linux-live-repeat \
  target/fork-mvp-9a43ce12-linux/evidence \
  target/fork-mvp-9a43ce12-collected/synthetic-review-pins
```

### Exact retained Claude Assignment on the work Mac

The separate attended qualification uses the approved work organization and the unmodified CLI's own retained sign-in. Set `a51` to the current verified Mac installation. Check the pinned imported runtime with `"$a51" doctor --managed claude`. No employer checkout is needed. Begin with an ordinary Director-approved synthetic Assignment. Its single `source_input` must select the same supported file and revision as the output selector. Use an existing retained profile for the selected organization or complete the separate official sign-in first. The Assignment has no shell, file, or MCP tools, Archive access, or delegation. It cannot execute the returned artifact. [Import the pinned runtime](../INSTALLATION.md#bring-claude-code-to-a-base-synthetic-installation) · [Publish and grant a synthetic source](../OPERATOR_RUNBOOK.md#publish-and-review-a-native-starter-source) · [Official sign-in and retained profile scope](../AUTHENTICATION.md#live-isolated-synthetic-coding-smoke)

Review the exact model-visible input, output selector, organization, and recipient before approving. Hash the exact approved review file for the launch. The launch requires that exact saved approval and uses the selected retained profile. It has no browser fallback. An attempted launch consumes the approval, including a failed or interrupted attempt.

```bash
"$a51" contractor claude-assignment-preview "$state" "$assignment" "$org_uuid" \
  > "$review"
cat "$review"
"$a51" contractor claude-assignment-approve "$state" "$assignment" "$org_uuid" "$review"
review_sha256=$(shasum -a 256 "$review" | awk '{print $1}')
"$a51" contractor claude-assignment-run "$state" "$assignment" "$org_uuid" "$review_sha256"
"$a51" log "$state" --execution "$execution"
```

This route verifies a bounded, typed synthetic workload and records the exact artifact through the normal broker and ledger after verified cleanup and guest reap. It denies unsupported policy states and scope changes. A successful sign-in or earlier fixed smoke cannot establish ordinary Assignment execution. Keep the exact release, approved Assignment and review digest, execution ID, output digest, and cleanup evidence. The work Mac never uses the Director's personal OpenAI account. Keep feature readiness and live acceptance pending until the required exact run is recorded.

Verify the two-file Mac result attachment with the independently selected source, already authenticated Mac archive, approved review digest, and expected artifact digest. The attachment contains the completed result and its checksum manifest. Keep raw provider output, reusable credentials, and profile storage out of the attachment.

```bash
python3 -I ops/functional-live-evidence.py verify-attachment \
  "$source_sha256" "$verified_mac_archive" "$review_sha256" \
  "$expected_artifact_sha256" "$mac_evidence"
```

The unattended command above collects and verifies the live result itself. For an account-free run with an independently approved and executed receipt, use `attach-live` after FM-01 through FM-04 pass. This offline command checks the prior Linux observations and current Mac receipt before updating the verdict. It sends no provider requests. A missing or rejected attachment leaves FM-05 blocked.

```bash
bash ops/functional-mvp.sh attach-live "$run" "$mac_evidence" \
  --approved-review-sha256 "$review_sha256" \
  --approved-artifact-sha256 "$expected_artifact_sha256"
bash ops/functional-mvp.sh status "$run"
```

## Read the evidence

The prior exact signed baseline is source `112abb46e54f93d30e02377662919727a4fa683b5ac299c1ba0ef63b8c82a67a`, transfer `950f9a9b72a0ce0616f9d0776716f27d5d45aa8c9b26584bc29e5669f7e83c4f`, policy 11. Both installed wrappers and qualifiers recorded `complete/0`. The following observations belong to that source. A later automation run needs its own source and result.

| Observation | Linux x86-64 | Apple silicon |
| --- | ---: | ---: |
| Release tests | 423 passed plus the separately passing RSS test | 337 passed |
| Full installed synthetic smoke | 392.19 seconds | 1,028.00 seconds |
| Protected-format Native rehearsal | 1.10 seconds | 6.32 seconds |
| Located evidence observations | 38, none missing | 37, none missing |
| Ordinary scope and protected-entry denial checks | 30 and 7 | 30 and 7 |
| Separate Three Locks pilot | 3 component artifacts, 2 transcript passes, 0 inference requests | 3 component artifacts, 2 transcript passes, 0 inference requests |

The pair record, independent-review template, raw index, and portable tar are under `target/area51-final-112abb46`. The portable tar SHA-256 is `47bb500526724d4097d3c2d5ddc1166447169fbc67a66d38c3b624004cc98c5f`. The unsigned review evidence manifest SHA-256 is `5ac4edf51162fb4ae83ae67578ab79854b4aefca53d30ed8835cb33888990c64`. The raw index SHA-256 is `95c33914290f14e23ab114cdc08209a3e4056f8035e706e8ca981d7a69f1b51f`. The index locates scoped fixture observations. Check the raw logs and the matrix for cases the fixtures do not cover. [Exact baseline results](../SECURITY_TEST_REPORT.md#verified-112abb46-pair) · [Coverage matrix](../SECURITY_TEST_REPORT.md#mandatory-adversarial-verification-coverage)

## Keep operational decisions separate

- A synthetic handoff verifies the archived builds and their exercised controls. Independent release review requires trust inputs obtained through separate custody and the reviewer's own signed decision. Save that decision outside the checksummed bundle and keep the bundled draft unchanged. [Reviewer procedure](verification/current-release/README.md)
- Protected activation requires a designated deployment, actual current conformance, an independently held authority, and explicit approval for the exact deployment and Assignment. The protected-format synthetic rehearsal uses a bounded loopback scenario. It grants no operational authority. [Protected deployment procedure](../BOOTSTRAP_HANDOFF.md#verify-a-reviewed-native-deployment)
- A live managed route requires a separately approved host, workspace and account, model, recipient and limits. The paired synthetic automation uses no live account. Any attended work-Mac Claude qualification has its own record and retains its account boundary inside the official CLI. There is no new managed Native enrollment requirement for the Functional MVP. [Managed account procedure](../AUTHENTICATION.md#managed-workspace-qualification-evidence)
- Synthetic encrypted recovery verifies exact controlled exports. Protected backup use needs designated ciphertext and key custodians, approved retention and a selected recovery location. [Custody procedure](../BOOTSTRAP_HANDOFF.md#rehearse-separate-backup-custody)
