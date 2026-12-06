# Operator runbook

Start with `area51 doctor` for routine troubleshooting. The `area51 poc` (proof of concept) commands are engineering diagnostics and qualification fixtures. Use disposable test state and follow the procedure for the specific fixture. A passing fixture does not enable protected operation.

## Qualify the runtime

1. Use an approved test host with the built-in virtualization facility available. Build the pinned candidate runtime and worker using [the installation steps](INSTALLATION.md).
2. Run `area51 doctor` from the same environment that will launch the fixture. If the KVM node is absent, check whether the current process environment hides the device. Use an already authorized host process with KVM access for hardware conformance. Keep system protections enabled.
3. Run `area51 poc runtime <bundle>` to load both native libraries and validate the candidate configuration. This command exercises native API calls without booting a guest. Use the vetted fixture binary and run `area51 poc run <bundle> <worker>` for actual VM tests. The final execution-limit probe expects SIGKILL or SIGXCPU on Linux and SIGALRM on macOS.
4. Record architecture, OS release, runtime and worker hashes, command output, and failure codes. Record startup as time until a broker HELLO is received. Compare first and replacement launches without claiming a cache-cold measurement unless cache state is verified. A failed or skipped mandatory test leaves that configuration unqualified.
5. Each successful run removes the broker listeners and reaps its children. For an interrupted run, inspect only the specific fixture child processes and temporary paths attributable to that invocation. The POC uses temporary directories prefixed `a51-` and synthetic `host-canary` files. Broad cleanup is outside this workflow.

## Open the Director console

Run `area51` in a terminal after `area51 init` initializes your default state. For a custom state directory, use `area51 director console "$state"`. Both terminal input and terminal output are required.

- `/programs` lists the Program catalog and Assignment placements.
- `/mission PROGRAM` displays the latest private note for the named Program.
- `/program-resources PROGRAM` displays resource limits and recorded usage for the named Program. It uses the same read-only projection as `area51 program resources`.
- `/account-status PROFILE DIRECTORY` shows locally recorded status for one profile in the specified account directory. It opens no provider connection.
- `/status EXECUTION` inspects a managed execution by ID.
- `/assembly CLAMP_EXEC INVERT_EXEC SEVERITY_EXEC` reviews the exact Assembly manifest. Use the displayed `/approve CODE` to approve that selection.
- `/log EXECUTION` shows events for that execution. `/log` shows the full Operations Log.
- `/assign DRAFT` opens the exact review for a synthetic Assignment draft file. Enter the displayed `/approve CODE` command after reviewing it.
- `/archive-proposal ID` shows one proposal and its exact base. Review the displayed changes, then enter the one-use `/approve CODE` if offered. Acceptance records a new Archive revision. If the base advanced, review the current base before preparing another proposal.
- `/clearance-request ID` displays a worker's recorded information request.
- `/clearance DRAFT` opens the exact review of a synthetic Clearance draft. Enter the displayed `/approve CODE` after reviewing the source, recipient, payload, purpose, and expiration.
- `/commission ID` starts the Assignment just approved in that console and returns the prompt. The console tracks one live commissioning job at a time.
- `/job` shows the latest Commission's startup or execution status. Once it reports an execution ID, use `/status EXECUTION` and `/log EXECUTION` to inspect it.
- `/stop EXECUTION` requests a stop after rechecking the Director identity bound to the console. Wait for `stopped` before treating the execution as finished.
- `/help` lists the commands. `/quit` or end of input closes the console. An accepted Commission's supervisor continues the managed run and records its outcome. Reopen the console or use the CLI to inspect or stop it.

The console rechecks the local Director identity for each workflow. A new preview replaces any pending confirmation. A confirmation or launch attempt consumes its session permission. If a draft changes, review it again. A successful approval is durable and the CLI can also commission the reviewed Assignment. Console output can remain in terminal scrollback, so use a trusted local terminal for private notes.

## Create and list synthetic Programs and Cells

Use an owner-only Director state directory outside the installation and checkout. The catalog lives in that state's existing versioned SQLite ledger. Program and Cell names are case-sensitive and accept up to 64 ASCII characters. Start with a letter or digit and use letters, digits, spaces, hyphens, underscores or periods.

```bash
area51 init "$state"
area51 program create "$state" "Synthetic monitor"
area51 cell create "$state" "Synthetic monitor" "Input"
area51 program list "$state"
```

The list includes empty Programs and shows existing Assignment placements. A repeated name in its existing scope returns an error. Creating a Cell requires its Program to exist. These commands create organizational records for synthetic work. The fixed fixture's separate approval command still binds its Assignments to their reviewed Cells.

## Review selected files from a synthetic checkout

Create a private JSON file that names an existing Program and Cell and lists the exact checkout-relative files to stage. Each file has a name and revision for use in the Assignment review. The current limit is four UTF-8 files, 4 KiB each and 8 KiB across the selection.

```json
{
  "program": "ThreeLocks",
  "cell": "Rules",
  "files": [
    {"path": "CONTRACT.md", "name": "contract.md", "revision": 1},
    {"path": "src/rules.rs", "name": "rules.rs", "revision": 1}
  ]
}
```

```bash
umask 077
area51 source checkout-preview "$state" "$checkout" selection.json > checkout.review
cat checkout.review
area51 source checkout-approve "$state" "$checkout" selection.json checkout.review
```

The preview shows the exact contents and digest of every selected revision. Approval rereads the selection and rejects a changed review, changed file or conflicting immutable revision. All files stage together in the named Cell. The Assignment needs a separate review to grant any of those revisions to a worker. The importer never copies the checkout wholesale or runs repository code.

## Run a reviewed repository Assignment on Linux

Use a signed synthetic installation for a small, non-sensitive checkout. Stage each input with the previous procedure. Create an Assignment draft with `assignment`, `program`, `cell`, `brief`, `output`, `output_revision`, `inputs`, and an optional Unix `expires_at`. Each input specifies `path`, `name`, and `revision` as in the checkout selection. Include the existing output path in the reviewed inputs so AREA51 can bind its exact base digest. One Assignment can replace one existing UTF-8 file within the 4 KiB artifact limit.

This example uses the checkout selection above and Assignment ID `701`. Save it as `assignment.json`. Use an unused Assignment ID for each new job.

```json
{
  "assignment": 701,
  "program": "ThreeLocks",
  "cell": "Rules",
  "brief": "Implement the scoring in src/rules.rs according to CONTRACT.md. Replace only the approved output and finish after readback succeeds.",
  "output": "src/rules.rs",
  "output_revision": 2,
  "inputs": [
    {"path": "CONTRACT.md", "name": "contract.md", "revision": 1},
    {"path": "src/rules.rs", "name": "rules.rs", "revision": 1}
  ]
}
```

```bash
umask 077
area51 assign repository-preview "$state" assignment.json > assignment.review
cat assignment.review
area51 assign repository-approve "$state" assignment.json assignment.review

area51 auth repository-inference-preview "$state" "$assignment" "$profiles" "$profile" "$model" 2 4096 > recipient.review
cat recipient.review
area51 auth repository-inference-approve "$state" "$assignment" "$profiles" "$profile" "$model" 2 4096 recipient.review
area51 auth repository-inference-run "$state" "$assignment" "$profiles" "$profile" "$model" 2 4096 --accept-provider-usage-without-hard-cap
area51 source checkout-patch "$state" "$checkout" "$execution" > replacement.review
```

Use the exact account, model and destination allowed for those inputs. The recipient review includes the first outbound request and the local usage limits. The provider can exceed the confirmed-token threshold in one response. Use the execution ID printed after a verified replacement is published. The patch review includes exact old and new contents and their digests. Review and apply the change with your normal source-control workflow. [Three Locks pilot and limits](SECURITY_TEST_REPORT.md#three-locks-linux-live-pilot-pass)

### Check and assemble reviewed repository outputs

Use the [Three Locks fixture](fixtures/three-locks/README.md) to rehearse this sequence with synthetic inputs. The [Linux manual](docs/man/man1/area51.1) describes the repository commands under **Commissions and Program Limits**, **Cross-Cell Clearance**, and **Assembly Facility**.

1. For a synthetic child check, approve the scoped parent and child repository Assignments first. Review the exact Commission and start the parent with a Director-supplied reference replacement. The child runs in a separate VM and records a check receipt without publishing an artifact.

   ```bash
   area51 commission repository-preview "$state" "$parent" "$child" > child.review
   area51 commission repository-approve "$state" "$parent" "$child" child.review
   area51 poc repository-native "$state" "$parent" "$replacement" --child "$child"
   ```

2. For a guest-only Clearance check, prepare `clearance.json` with `source_execution`, `recipient_assignment`, `first_line`, `line_count`, `purpose`, and a future Unix `expires_at`. Select a fresh, separately approved repository recipient. Inspect the exact excerpt before approving it. Use the printed approval ID for the one-use check. The check publishes no replacement and grants no inference recipient access.

   ```bash
   area51 clearance repository-preview "$state" clearance.json > clearance.review
   area51 clearance repository-approve "$state" clearance.json clearance.review
   area51 clearance repository-check "$state" "$recipient" "$clearance_approval"
   ```

3. With the optional Assembly compiler installed, prepare `assembly.json` with the Program, a fresh 32-digit lowercase hexadecimal `nonce`, a future Unix `expires_at`, the staged Rust `entry`, and an `inputs` array sorted by unique path. Each input identifies a producing execution or an exact Director-published Cell, name and revision. For an independent transcript check, specify the literal arguments, stdin bytes, expected stdout byte count and SHA-256, and expected exit status in the `oracle` object. Keep the expected transcript with the Director. Inspect the preview, then use the printed approval ID to run and the printed run ID to retrieve the result.

   ```bash
   area51 integrate repository-preview "$state" assembly.json > assembly.review
   area51 integrate repository-approve "$state" assembly.json assembly.review
   area51 integrate repository-run "$state" assembly.json "$assembly_approval"
   area51 integrate repository-result "$state" "$assembly_run"
   ```

   Review the origin of each input as well as its digest. The guest plan hash binds the bytes and paths sent to the compiler. The exact Director review also binds the source Cell and revision or the producing execution and its restrictions. A source from another Cell is not interchangeable merely because its bytes match. An artifact must come from the selected Program and keep its approved output path. After changing any input origin, create a fresh nonce, preview the new draft and obtain a new approval. An ordinary guest-reported pass is not equivalent to a matching Director-reviewed Oracle result.

   The [account-free Three Locks driver](ops/smoke-three-locks-controls.sh) runs all three checks against an explicitly supplied trusted reference checkout. Pass the absolute installed executable path, a new absolute pilot directory outside the source checkout, and the absolute reference checkout path.

## Review and commission a synthetic Assignment

Use an installed synthetic package, an initialized Director state and an existing Cell. Save a draft in a private file. This example selects the built-in percentage clamp fixture at the approved output revision.

```json
{
  "assignment": 700,
  "program": "Synthetic monitor",
  "cell": "Input",
  "file": "clamp.rs",
  "revision": 42,
  "brief": "Produce the synthetic percentage clamp fixture."
}
```

```bash
area51 assign preview "$state" "$draft" > "$review"
# Inspect the exact preview before approving.
area51 assign approve "$state" "$draft" "$review"
area51 commission "$state" 700
area51 poc artifacts "$state"
```

The review binds the Director, Cell, exact brief and file revision to the installed package and synthetic inference route. The synthetic provider generates one of three fixed source fixtures for `clamp.rs`, `invert.rs` or `severity.rs`. It receives the approved brief, and the fixture selection depends on the file. Use a new Assignment ID when changing an approved scope or upgrading the installed package. Rerun `area51 init "$state"` after an upgrade to migrate the ledger. Approval and commissioning use the synthetic profile while protected admission remains disabled.

Commission prints the execution ID at startup. Use that ID from another terminal to inspect the run or request a stop.

```bash
area51 status "$state" "$execution"
area51 stop "$state" "$execution"
area51 status "$state" "$execution"
```

A stop request durably revokes the execution. The original commission process observes the revocation and reaps its own worker. Status reports `stopped` after teardown and `completed` after the completed artifact commits. A crash or a failed terminal ledger write can leave `teardown unconfirmed`. Once the ledger is writable, run `area51 recover "$state"` to verify the freed lease, record the abandoned outcome and revocation, and remove the matching scratch. A fresh Commission uses a new execution.

Set `expires_at` in a managed Assignment draft to include a cutoff in UTC Unix seconds. Review that timestamp alongside the exact scope and capsule. Approval and launch require a future cutoff. A Commission review shows the child's effective cutoff, which is the earlier of its own cutoff and its parent's. When a live execution expires, the supervisor denies subsequent broker work and records `expired` with revocation after teardown. Output already committed within the cutoff remains in the Director's records. The managed Native profile applies a five-second CPU limit and a separate 60-second wall timer on Linux and Apple silicon. Linux enforces the CPU limit with a kernel resource limit. Apple silicon samples host process CPU usage. An earlier reviewed cutoff shortens the wall timer.

## Exercise Native streaming with a local fixture

Prepare a Director-approved synthetic Native Assignment and a private file containing its expected output. The Assignment must be a plain root using a supported output selector, with no optional source, Archive, delegation, replacement or component-check grants.

```sh
area51 infer-local "$state" "$assignment" "$expected_output"
```

Review the exact Assignment and loopback HTTPS recipient, including its TLS certificate fingerprint and the output digest. Enter the full `approve` line shown in the prompt to run the fixture. Closing input declines the review. On success, inspect the published artifact and the three confirmed fixture requests with the Operations Log and `area51 auth managed-inference-usage "$state"`. The command uses the installed Native guest and a deterministic local server. It opens no provider account.

## Review a managed Commission

Approve the parent and child Assignments individually. Both must belong to the same Program and Cell and have the same exact source file grant and revision. Use a separate brief for the child. This synthetic profile permits one child per acknowledged parent execution. Review a total child launch budget from one through eight for the parent Assignment. The default budget is one. Set `--child-budget` to the same value on both review commands to choose a different limit.

```bash
area51 commission preview "$state" "$parent" "$child" > "$review"
area51 commission approve "$state" "$parent" "$child" "$review"
area51 commission "$state" "$parent"
```

The parent requests the exact child through its broker. Before launching the child microVM, the broker reserves a slot in the parent Assignment's budget. Concurrent parents and retries share that budget. A failed launch or a stopped child keeps its reservation. The Director can stop the parent to revoke its child, and each run reports its own teardown. The Operations Log records reservations, exhaustion and revocations.

The child's artifact stays in the Director ledger with its own execution and provenance. The child receives no parent transcript, Archive grant, Clearance or further delegation. Earlier Commission reviews without a budget require fresh reviewed Assignments.

## Limit concurrent workers and guest memory in a synthetic Program

```bash
area51 program worker-limit "$state" "$program"
area51 program worker-limit "$state" "$program" 2
area51 program memory-limit "$state" "$program"
area51 program memory-limit "$state" "$program" 896
area51 recover "$state"
```

Both limits are optional until configured and apply across all Cells in the Program. A managed native or Codex worker, a Commission child or a managed Assembly holds one slot and reserves its configured guest RAM before launch. A standard guest reserves 128 MiB. A guest with the compiler or Codex payload reserves 768 MiB. The example allows one standard guest and one expanded guest to run concurrently. Host VMM overhead is outside the guest memory limit. After broker authentication, admission requires positive host RSS within the profile's ceiling. The standard ceiling is 384 MiB on both hosts. The expanded ceilings are 1,280 MiB on Linux and 1,536 MiB on Apple silicon. The managed watchdog polls the same limit every 50 ms and rejects publication when it cuts off a worker. It samples per-process memory. Sub-interval peaks and aggregate host memory remain separate qualification work. [Memory cutoff evidence](SECURITY_TEST_REPORT.md#apple-silicon-expanded-rss-calibration)

Independent Programs have independent capacity. Lowering a limit applies to future launches. A Commission denied for Program capacity keeps its child launch allowance. After a Director interruption, `recover` removes verified abandoned reservations and leaves live leases in place. If a reserved scratch name has an invalid marker, capped launches fail closed and recovery reports the unrecognized entry.

During an upgrade, stop starting workers from the old installation before trusting the new limits. Existing legacy leases count toward their recorded Program. A lease with no recorded guest memory charge reserves the expanded size. When a legacy lease cannot be assigned to a Program, it occupies one worker slot and reserves the expanded guest size in every capped Program until recovery removes it.

`recover` records an `abandoned` outcome when the exact lease for an unfinished Assignment passes recovery checks. Use `area51 status "$state" "$execution"` and `area51 log "$state" --execution "$execution"` to inspect the terminal outcome and revocation. A missing lease alone still yields `teardown unconfirmed`. Recovering a lease leaves its audit and historical disclosures available.

Run `area51 program resources "$state" "$program"` to review configured limits, held and recoverable reservations, reserved guest RAM, and durable inference usage without modifying Program state. A recoverable reservation still counts against capacity until cleanup. Configured guest RAM is separate from actual host memory use.

Use `area51 program browse-resources "$state" "$program"` to open the same read-only projection in a local browser. The session is scoped to the Program selected in the terminal. Close the terminal service when finished.

## Limit lifetime inference requests in a Program

```bash
area51 program inference-request-limit "$state" "$program"
area51 program inference-request-limit "$state" "$program" 100
```

The limit applies to the combined lifetime count of durable native and Codex Contractor request reservations for the named Program. Both routes reserve in the same ledger before contacting the provider. A reservation remains charged after a completed, interrupted or unconfirmed request. Lowering the limit to the current usage or to zero denies future reservations while preserving the usage history. Assignment-level request limits and exact inference recipient reviews still apply. The Program limit counts requests in place of tokens or cost.

Use `area51 program inference-token-limit "$state" "$program"` to inspect confirmed usage and pending token allowances. Set a ceiling by adding a maximum token count. Each request reserves its remaining reviewed token allowance before dispatch. Confirmed provider usage replaces the hold, and a request without a confirmed receipt keeps the hold. Legacy pending requests without a recorded allowance block new inference under a configured token limit. If the provider reports usage above the reserved allowance, the ledger records that usage and withholds the result. The ceiling governs local admission and accounting. The subscription endpoint can return more tokens than the reservation.

## Set a Program estimated-cost policy

Use the exact account, model and endpoint from the Director's inference review. Define the input and output rates in micro-USD per million tokens. Increase the rate revision for the same recipient when policy changes. Configure rates before the first request when the Program will use a cost limit.

```bash
area51 program inference-cost-rate "$state" "$program" "$account" "$model" "$endpoint" \
    "$revision" "$input_micro_usd_per_million" "$output_micro_usd_per_million"
area51 program inference-cost-limit "$state" "$program" "$estimated_micro_usd"
area51 program resources "$state" "$program"
```

AREA51 reserves a conservative estimate before provider dispatch and prices confirmed token usage using the rate revision attached to each request. Unconfirmed requests keep their holds. Earlier requests without a recorded rate remain unpriced and block capped admission. The rates come from the Director's policy. They are independent of provider billing and subscription spend.

## View one account from the Director browser

Run `area51 auth browse "$state" "$profiles" "$profile"`, open the displayed URL and choose **Account status**. The authenticated session shows the status snapshot captured for the selected profile at startup. Reopen the session after a credential change to see the latest local status. Use the terminal account commands to enroll, refresh and sign out.

## Assemble a managed three-Cell Program

Select the completed managed execution IDs for the Clamp, Invert and Severity components, in that order. Each must belong to a distinct Cell of the same Program. Use a verified installation built with `--assembly-compiler`.

```bash
area51 integrate preview "$state" "$clamp" "$invert" "$severity" > "$review"
area51 integrate approve "$state" "$review" "$clamp" "$invert" "$severity"
area51 integrate run "$state" "$clamp" "$invert" "$severity"
area51 log "$state"
```

To approve the same selection in the authenticated local browser, run `area51 integrate browse "$state" "$clamp" "$invert" "$severity"`, open the displayed URL and select **Assembly review**. The browser shows the exact manifest and records approval for that selection. Start the run from the Director terminal with `area51 integrate run` when ready. After the run, open its **Assembly result** link in the browser Operations Log to see the recorded outcome and exact manifest.

If the managed guest returns a compiler failure, the exact failed result also keeps its bounded diagnostic. Read it in the authenticated browser or via `/assembly-result RUN` in the Director console. Generic host failures record the failed outcome. The guest diagnostic is private ledger data and is included in a complete ledger backup.

The manifest names each producing execution, artifact digest, file revision and Cell restrictions, along with the verified compiler overlay digest. Substituting a different execution requires a different review even when its artifact has identical bytes. The run stages the exact reviewed artifacts in a separate confined VM with a Director-owned scratch lease and executes the fixed status-monitor acceptance cases. The compile profile still needs protected qualification. Build the test package with both `--assembly-compiler` and `--codex-contractor` to run the complete synthetic Director scenario with `bash ops/smoke-managed-assembly.sh "$prefix"`.

In the interactive Director console, enter `/assembly CLAMP_EXEC INVERT_EXEC SEVERITY_EXEC`, inspect the manifest and enter the displayed `/approve CODE`. Enter `/integrate` in the same console to run that approved manifest and display its recorded run ID. Enter `/assembly-result` for the most recent run in this console or `/assembly-result RUN` for a specific outcome. The result view checks the current Director identity and reads the recorded manifest without modifying the ledger.

## Release a synthetic Assembly result

After a successful managed Assembly, write a private feedback draft for the exact contributing execution and its root Assignment. Set the expiry to a Unix timestamp no more than ten minutes ahead.

```json
{
  "run": 1,
  "source_execution": 19,
  "recipient_assignment": 809,
  "expires_at": 1800000000
}
```

Replace the example IDs and timestamp with your actual values, then review and approve the exact payload.

```bash
area51 integrate feedback-preview "$state" "$draft" > "$review"
area51 integrate feedback-approve "$state" "$draft" "$review"
area51 commission "$state" "$assignment" --assembly-feedback "$run"
area51 log "$state" --execution "$execution"
```

The native worker can receive a fixed statement that the Assembly tests passed with its contributed component. The review and Director audit retain the manifest digest and contributing execution. Delivery consumes the approval when attempted, including an interrupted send. Existing lineage exposure limits still apply. Output from the receiving execution carries the Assembly's input Cell restrictions.

## Run a synthetic Codex contractor

Use a verified synthetic installation with the packaged Codex payload or [import the pinned Linux executable](INSTALLATION.md#bring-a-codex-binary-to-a-base-synthetic-installation). Review a synthetic Clamp Assignment without Archive or Commission grants. Then review its exact Codex destination and approve it separately.

```bash
area51 contractor preview "$state" "$assignment" > "$review"
area51 contractor approve "$state" "$assignment" "$review"
area51 contractor run "$state" "$assignment"
```

The run prints its managed execution ID. Use `area51 status "$state" "$execution"` or `area51 stop "$state" "$execution"` from another terminal. The supervisor polls the ledger and interrupts a blocked Codex broker exchange when it observes revocation. Status records the stop after the worker has been reaped and the terminal result commits. The Operations Log records the contractor binding and labels a published artifact as Codex output. This workflow uses a fixed, credential-free inference fixture and accepts only the reviewed structured source. A separate approved Linux test used the host-mediated subscription route. Managed workspaces and protected Contractor operation still require qualification. [Recorded live Contractor result](SECURITY_TEST_REPORT.md#managed-contractor-responses-recipient)

## Rehearse a Claude coding deliverable

Use a verified synthetic installation with the pinned Claude Code executable
and musl loader for the Linux guest. Run `area51 contractor smoke claude` to
check tool denials, then `area51 contractor rehearse claude` to verify that the
unmodified CLI returns an exact replacement for a synthetic Rust function.
The commands use separate disposable guests. The rehearsal uses a fixture
inside the guest, not a Claude model or an account. It does not read or
publish checkout files. Do not use it as readiness evidence for live
Enterprise Assignments. [Managed Claude sign-in status](AUTHENTICATION.md#claude-code-managed-contractor-route)

## Recover a managed Assignment from a checkpoint

Capture a bounded source checkpoint from a reviewed synthetic Assignment. Supply `--clearance SOURCE` if the capturing run needs an existing exact Clearance. Capture prints the source execution ID after the VM has been reaped.

```bash
area51 checkpoint capture "$state" "$assignment"
area51 checkpoint preview "$state" "$source_execution" > "$review"
area51 checkpoint approve "$state" "$source_execution" "$review"
area51 checkpoint resume "$state" "$source_execution"
```

Review the checkpoint digest, exact source bytes, Cell restrictions, destination package and Assignment before approval. A fresh VM receives the approved checkpoint once and completes the synthetic task. The Operations Log records the source seal, restoration attempt, exact-byte acknowledgement and eventual artifact. A canceled restore consumes its attempt once reserved. A new attempt requires a newly captured and reviewed checkpoint. The current profile restores the bounded source file and leaves all other guest state behind.

For a plain Native inference Assignment, append `--capture-checkpoint` to `infer-local`, or consistently append it to `auth managed-inference-preview`, `auth managed-inference-approve`, and `auth managed-inference-run`. The exact review binds the checkpoint disposition. The run seals the verified output after the source VM exits. Approval to restore remains separate. Use `checkpoint preview` and `checkpoint approve`, or open the selected Program with `area51 program browse-resources "$state" "$program"` and choose **Review a checkpoint**. Then run `checkpoint resume` from the terminal.

### Hand off sealed source to a new Assignment

```bash
area51 checkpoint handoff "$state" "$source_execution"
```

The command prints a read-only selector named `checkpoint-<opaque-id>.rs@1`. Add the printed file and revision to the `source_bundle` array of a new Assignment draft in the same Program and Cell. Inspect the origin execution, exact bytes and SHA-256 in the Assignment preview before approval. A hosted model also needs a fresh recipient review that explicitly selects this source. Use `area51 source disclosure "$state" "$new_execution"` to inspect the resulting worker receipt.

Only a sealed synthetic native source checkpoint whose recorded lineage fits its original Cell is eligible. The handoff copies the bounded source bytes and preserves their origin. The new Assignment carries its own brief, grants and inference destination. Prior run history and runtime state stay with the original execution. The one-use checkpoint resume workflow has its own review.

## Read the Operations Log

```bash
area51 log "$state"
area51 log "$state" --execution "$execution"
```

The initialized Director receives one JSON object per event from a consistent ledger snapshot. Each event has an ID stable within that ledger. `recorded_at` is Unix time in seconds. Older records without a timestamp use `null`. Records with equal timestamps use a deterministic tie order. The execution filter selects that exact execution and retains references such as its Commission parent. Program-wide Assembly events appear in the unfiltered view and carry the approved manifest digest and run outcome. The log shows metadata and digests. The browser links a published event to its verified artifact and Cell restrictions. It displays printable content as escaped text and uses Base64 for other bytes.

## Review a synthetic Director snapshot

Choose a new directory outside the checkout, installation and live Director state. The command creates it with mode `0700` under an existing trusted parent.

```bash
area51 snapshot create "$state" "$snapshot"
area51 snapshot verify "$snapshot"
area51 snapshot programs "$snapshot"
area51 snapshot mission "$snapshot" "$program" "$revision"
area51 snapshot archive "$snapshot" "$page" "$revision"
area51 snapshot artifact "$snapshot" "$execution" > "$artifact"
area51 snapshot log "$snapshot" "$execution"
```

Mission, Archive and artifact review emit raw bytes. Keep redirected output and the two snapshot files in protected storage. Together `snapshot.sqlite3` and `snapshot.json` are sufficient for read-only review from the local account that owns the files. Keep the snapshot directory at `0700` and both files at `0600` when copying them. Verify after copying. Snapshot creation verifies and publishes the complete directory atomically. Capture and review both limit the database image to 256 MiB. Review opens only the exact manifest-matching bytes in memory. A process interruption can leave a private `.a51-snapshot-*` staging directory in the destination parent. A parent sync error can occur after the complete snapshot is already visible. Keep the previous verified copy until its replacement is verified. Recovery review leaves live state unchanged and supplies no execution or conformance authority. The files contain plaintext synthetic data.

To authenticate an archived synthetic snapshot, select the reviewer public key independently of the snapshot and receipt. Keep the detached receipt outside the two-file snapshot directory.

```bash
area51 snapshot sign-synthetic "$snapshot" "$reviewer_private" "$receipt"
area51 snapshot verify-signed "$snapshot" "$reviewer_public" "$receipt"
area51 snapshot verify-signed "$snapshot" "$reviewer_public" "$receipt" mission "$program" "$revision"
```

Signed review checks the exact manifest signature and database digest before opening those same bytes as a read-only in-memory database. Review creates no plaintext database file. The database image is limited to 256 MiB and checks a 30-second transfer deadline between filesystem operations. An OS-blocked operation can exceed that deadline. SQLite also uses memory for its queries and temporary tables. The original snapshot remains plaintext, and host swap or crash dumps can retain process memory. The receipt verifies read-only integrity against the selected key. Production key custody, encryption, retention and live restore remain separate.

### Keep an encrypted signed snapshot backup

Use separate existing directories for the new backup file and its new recovery key. Seal verifies the independently selected reviewer signature and exact database before writing either file.

```bash
area51 snapshot seal-synthetic "$snapshot" "$reviewer_public" "$receipt" "$new_key" "$new_backup"
area51 snapshot verify-sealed "$backup" "$reviewer_public" "$key" "$expected_sha256"
area51 snapshot verify-sealed "$backup" "$reviewer_public" "$key" "$expected_sha256" \
  recover-knowledge "$program" "$mission_revision" "$archive_page" "$archive_revision" "$recovery"
```

Record the printed ciphertext SHA-256 independently when you select the backup. Keep the mode-0600 key separately from the ciphertext and keep the trusted reviewer public key independently. Verification requires the exact retained digest, the decryption key and the reviewer signature. It opens verified SQLite bytes read-only in memory and supports the same inert review and export operations as signed snapshots.

Sealing leaves the original plaintext snapshot and detached receipt in place. Manage their custody and retention separately. The ciphertext reveals its version and byte length. The encrypted copy and SQLite verification can require two copies of the bounded image in memory, and host swap or crash dumps can retain plaintext. A failed or interrupted seal can leave an unused key, a private staging file or a complete ciphertext after a parent sync error. Confirm the independently recorded digest and run verification before retiring any previous backup. If a recovery key is lost, that encrypted copy cannot be recovered. There is no automatic pruning or live restore.

### Rehearse backup rotation and retention

1. Record the Director-approved retention window and owner for each ciphertext, recovery key, plaintext snapshot, and recovered result. Keep the trusted reviewer public key and each selected ciphertext digest independently of the backup location.
2. Seal a successor under a fresh key and confirm that each generation opens with its own recorded digest and key. Try the previous authentic backup using the successor's digest and verify that recovery creates no output. Retain the previous generation until the successor passes.
3. From the successor, recover one selected artifact and one explicit mission and Archive revision to a new private directory. Verify the exact bytes, lineage restrictions, and provenance against the expected records. A restore rehearsal exports evidence for Director review and grants no live execution authority.
4. Record the backup digests, verification results, retention decisions, and any residual copies. Keep recovered contents out of shared qualification logs. Account for staging directories, filesystem snapshots, offline copies, swap, and crash dumps when applying the retention policy. Record retirement as removal from the operator's custody inventory. Physical erasure depends on the storage and backup systems.

### Seal a synthetic snapshot through a separate reviewer

This candidate workflow captures committed SQLite state in memory, sends it over a local Unix stream to an explicitly selected full-image reviewer, then seals the exact reviewer-signed image. Use dedicated nonroot service identities with distinct UIDs in the same host credential namespace. Both sides must have a separately provisioned copy of the expected reviewer public key. Keep the private reviewer key accessible only to its holder.

Under the capture UID, run `area51 director status "$synthetic_state"`. Record the 32 lowercase hexadecimal digits after `Director` as the source pin and confirm the displayed local UID. The reviewer can create its disposable signing key with `area51 package keygen-synthetic "$reviewer_private" "$reviewer_public"`. Provision the public key and reviewed Director pin through the agreed trust channel. Leave the private key with the reviewer.

Use a new socket inside a canonical reviewer-owned directory with mode `0750`. Give the capture service group traversal of that directory. Select new output files in separate non-nested directories away from the source Director state. Start the one-shot reviewer under its UID first, then run the capture under the Director's capture UID.

```sh
area51 snapshot review-volatile-synthetic "$review_socket" "$capture_uid" "$reviewer_uid" \
  "$expected_director_id" "$reviewer_public" "$reviewer_private"
area51 snapshot capture-volatile-synthetic "$synthetic_state" "$review_socket" \
  "$capture_uid" "$reviewer_uid" "$reviewer_public" "$new_recovery_key" "$new_backup"
```

The producer checks the peer UID and verifies that the reviewer holds the pinned signing key before opening the catalog. Keep the printed ciphertext SHA-256 with the independently selected reviewer public key, and keep the recovery key separate from the backup. The ordinary `snapshot verify-sealed` command verifies and recovers the sealed bytes. If publication reports an I/O error, inspect both destination names before retrying. The key can exist before ciphertext is visible. Use new output names for a retry and preserve the previous verified backup.

The signed CLI passed the complete two-UID recovery workflow in an isolated Linux KVM guest. Qualification under the intended operational service identities and the independent operational custody review are required before using this path for protected state. RAM, temporary SQLite allocations, host swap and crash dumps remain part of the custody assessment. [Verification scope](SECURITY_TEST_REPORT.md#volatile-snapshot-reviewer-transport-prototype)

### Recover one signed snapshot artifact

Run this against a previously signed synthetic snapshot with its independently selected reviewer key.

```bash
area51 snapshot verify-signed "$snapshot" "$reviewer_public" "$receipt" recover-artifact "$execution" "$recovery"
```

Use a new directory outside the installation, checkout, and any live Director or snapshot directory. Recovery applies the existing canonical trusted-parent check and refuses ancestors containing the standard Director identity, ledger, or snapshot manifest names. These checks protect recognized on-disk layouts. The operator controls the destination and protects it against other processes running as the same user.

The command publishes the owner-only directory with both files in one no-replace operation under the same parent. It writes only `artifact.bin` and `recovery.json`. The descriptor records the selected execution, Assignment, source revision, verified byte count and SHA-256, recorded Cell restrictions, and the source snapshot and reviewer fingerprints. Retain the signed snapshot and receipt to independently re-check this provenance. The recovery descriptor has no independent signature and the recovered files confer no authority to launch or resume work.

A failed write before publication leaves the destination untouched. Ordinary errors clean up the private staging directory. A process interruption can leave plaintext in a staging directory. If syncing the parent fails after publication, a complete pair may still be visible at the destination. Decide retention and protected storage for the plaintext recovery separately from the signed backup.

### Recover one signed repository artifact

Select an exact completed repository execution and a new private output directory. The signed snapshot binds the original Director. Recovery also checks the stored execution, canonical capsule, acknowledged source receipts, artifact digest and Cell restrictions.

```bash
area51 snapshot verify-signed "$snapshot" "$reviewer_public" "$receipt" \
  recover-repository-artifact "$execution" "$recovery"
area51 snapshot verify-sealed "$backup" "$reviewer_public" "$key" "$expected_sha256" \
  recover-repository-artifact "$execution" "$recovery"
```

The export contains the exact replacement in `artifact.bin` and its provenance in `recovery.json`. The descriptor records `area51-repository-artifact-recovery-v1`, the checkout-relative file and revision, the approved base SHA-256 and the canonical capsule SHA-256. The export grants no commissioning authority. Keep it under the same plaintext retention and custody rules as other recovered artifacts.

### Record a sealed repository recovery witness

Rehearse recovery of one explicitly selected synthetic repository execution without writing the recovered artifact or its descriptor to disk. Use a private new witness file, a separate custody attestor key, and a new detached signature file. The recovery operator needs the independently retained ciphertext SHA-256, the expected snapshot reviewer public key, and the recovery key. The attestor reviews the witness under the agreed custody procedure before signing. The verifier can keep the recovery key offline.

```bash
area51 snapshot verify-sealed "$backup" "$reviewer_public" "$key" "$expected_sha256" \
  witness-repository-artifact "$execution" "$witness"
area51 snapshot sign-recovery-witness "$witness" "$attestor_private" "$attestor_public" "$signature"
area51 snapshot verify-recovery-witness "$backup" "$expected_sha256" "$execution" \
  "$reviewer_public" "$attestor_public" "$witness" "$signature"
```

The witness binds the exact ciphertext, snapshot reviewer, signed manifest, execution, artifact bytes, and the canonical repository recovery descriptor. Retain the expected ciphertext digest, execution, and both trusted public keys independently of the witness. Verification checks those selections, the current ciphertext and the detached custody signature. It relies on the custody attestor’s record of the rehearsal and grants no live restore or commissioning authority. A process with the attestor key can attest to a record it constructed, so key separation alone cannot establish independent custody. Protect the witness and signature under the Director-approved retention policy because hashes can reveal information about known content. Record the retention window, residual copies, and retirement separately.

### Recover a signed snapshot’s mission and Archive evidence

```bash
area51 snapshot verify-signed "$snapshot" "$reviewer_public" "$receipt" recover-knowledge \
  "$program" "$mission_revision" "$archive_page" "$archive_revision" "$recovery"
```

Select explicit revisions of a mission note and an Archive page from the same Program. Recovery uses the signed snapshot’s records even when the live Program has since changed. It atomically creates a new owner-only directory containing `mission.md`, `archive.md`, and `recovery.json`. The descriptor marks the bundle Director-only and records both hashes, the Archive’s original designation and Cell restrictions, and any accepted proposal provenance. Keep the signed source and its detached receipt to independently recheck the descriptor.

The recovered Markdown and metadata contain plaintext. Keep them in protected operator storage under the same destination and retention rules as recovered artifacts. The bundle carries no live ledger, identity, grants, checkpoints, credentials, or admission evidence. It supports offline Director review and has no import or resume operation.

## Publish and review a native starter source

For one to four named inputs, publish each immutable revision with `area51 source publish-named "$state" "$source_draft"`. The JSON draft uses the same `program`, `cell`, `file`, `revision` and `contents` fields as the single-file example below. Use lowercase ASCII filenames with no directory separators. Each file is limited to 4 KiB, and the total bundle is limited to 8 KiB.

In the Assignment draft, set `"source_bundle": [{"file":"limits.rs","revision":3},{"file":"logic.rs","revision":7}]`. The preview shows each name, revision, digest and exact content in filename order. Use the ordinary native commission workflow. Run `area51 source disclosure "$state" "$execution"` to inspect the per-file receipts. The current synthetic bundle workflow uses its own Assignment and excludes separate Archive retrieval and delegation grants.

Publish one UTF-8 synthetic source revision of up to 4,096 bytes for an existing Program and Cell. Use a canonical synthetic file name, such as `invert.rs`.

```json
{
  "program": "Synthetic monitor",
  "cell": "Input",
  "file": "invert.rs",
  "revision": 40,
  "contents": "// Reviewed synthetic starter.\n"
}
```

```bash
area51 source publish "$state" "$source_draft"
area51 source disclosure "$state" "$execution"
```

Add `"source_input": {"file": "invert.rs", "revision": 40}` to the Assignment draft. Review the exact input bytes and SHA-256 alongside the independently granted output revision. Publish a new revision for a changed input. Commission uses the ordinary managed native route. The synthetic provider preserves the reviewed starter in its generated artifact. Open the source disclosure after commissioning to see the exact acknowledged bytes. This workflow supports one source grant by itself and uses the local deterministic provider. Combining the input with Archive grants, delegation, checkpoint recovery, contractors or a hosted inference recipient still requires qualification.

## Publish and grant a synthetic Archive revision

Save the revision draft in a private file with its existing Program and Cell.

```json
{
  "page": 90,
  "revision": 1,
  "program": "Synthetic monitor",
  "cell": "Input",
  "director_only": false,
  "title": "Clamp contract",
  "markdown": "Use the reviewed synthetic percentage contract."
}
```

```bash
area51 archive publish "$state" "$archive_draft"
```

Add `"archive": {"page": 90, "revision": 1}` to a new Assignment draft. Review the revision, title and exact Markdown in `assign preview`, then approve and commission the Assignment as usual. This synthetic route supports one same-Cell revision. Director-only pages and revisions with cross-Cell restrictions are ineligible. A later publication leaves an existing grant pinned to its reviewed revision. Use a new Assignment ID to approve a different revision. Check the acknowledged disclosure with `area51 log "$state" --execution "$execution"`.

The managed native loop can search the reviewed title with a bounded ASCII case-insensitive substring. An Assignment without an Archive grant receives a generic denial. Inspect the exact Markdown and search payloads acknowledged by a selected execution with `area51 archive disclosures "$state" "$execution"`.

To allow a worker to propose a revision, include `"archive_proposal": true` beside that exact Archive grant. The broker stages the proposal after a verified source write. The Director can review it after the same execution commits its artifact. Use the proposal ID printed by `commission`.

```bash
area51 archive review "$state" "$proposal" > "$review"
area51 archive accept "$state" "$proposal" "$review"
```

Acceptance records a new immutable revision with the proposal's existing restrictions. An altered review, a stale base, a revoked producing execution or an already accepted proposal is rejected. A read grant alone does not authorize proposals.

## Review and release a synthetic cross-Cell Clearance

Choose a completed managed source execution and a reviewed Assignment in another Cell of the same Program. Save a private Clearance draft with the exact output text and purpose. Set `expires_at` to a Unix timestamp within the next ten minutes.

To exercise a worker-originated request in the installed synthetic profile, run `area51 poc information-request "$state" 701` against the intended receiving Assignment. The broker prints a request ID after the worker submits it. Inspect the reason, minimum useful answer and producing execution with `area51 clearance request "$state" "$request"`. The Operations Log records the request ID and provenance. The request grants no retrieval access. Once the Assignment has a request, its Clearance draft must bind that request ID.

```bash
expiry=$(( $(date +%s) + 300 ))
cat > "$draft" <<EOF
{
  "source_execution": 1,
  "recipient_assignment": 701,
  "information_request": $request,
  "payload": "Use this exact synthetic range contract.",
  "purpose": "Verify cross-Cell contract use",
  "expires_at": $expiry
}
EOF
area51 clearance preview "$state" "$draft" > "$review"
# Inspect the exact payload, recipient, artifact revision, policy and expiration.
area51 clearance approve "$state" "$draft" "$review"
area51 commission "$state" 701 --clearance 1
```

For an Assignment with no information request, omit `information_request`. The managed synthetic profile permits one request per reviewed Assignment and one bound approval per request. Only a completed, unrevoked producing execution can support Clearance. Reapproving the same review returns its existing approval. A new request or materially different approval needs a freshly reviewed Assignment in this profile.

To review the draft in the browser, run `area51 clearance browse "$state" "$draft"` from a trusted terminal. Open the one-time loopback link, choose **Clearance review**, then inspect the exact source, recipient, purpose, payload and expiry before choosing **Approve Clearance**. If the draft changes or the confirmation expires, open a fresh review. After approval, commission the reviewed recipient with `--clearance <source-execution>` as above.

In the Director console, use `/clearance-request ID` to inspect a request, then `/clearance DRAFT` and the displayed `/approve CODE` to review and approve the exact draft. Approval is durable. Use the same `area51 commission "$state" 701 --clearance 1` command to start the recipient and request delivery.

Use the receiving execution ID printed by `commission` with `area51 log "$state" --execution "$execution"` to see the release record. The source selector requests the reviewed release. Purpose is recorded for the Director. The broker checks the source, recipient, and any bound information request, and grants one send attempt across retries. The released result retains the source artifact's Cell restrictions, and this managed profile allows two distinct Cells per recipient lineage.

### Prohibit a Cell pair

The Director can approve a rule for two existing Cells in one Program.

```sh
area51 clearance prohibit-pair-preview "$state" "$program" "$cell_a" "$cell_b" > "$review"
area51 clearance prohibit-pair-approve "$state" "$program" "$cell_a" "$cell_b" "$review"
area51 clearance prohibit-pair-list "$state" "$program"
```

Once approved, Clearance and Assembly feedback deny new delivery reservations that would leave a recipient lineage exposed to both Cells. The check includes prior sends even if nobody acknowledged them, and follows the lineage across retries and descendants. Existing delivery records and provenance remain available to the Director. Approval is immutable in this workflow. Earlier exact Clearance and Assembly approvals remain subject to the active pair rule.

## Record and inspect private synthetic mission notes

Use the initialized Director state and an existing Program. Supply note text through standard input from a private file or pipe. The first note uses base revision `0`. Use the current revision as the base for later notes. A stale base is rejected so editors can review the current revision before retrying.

```bash
area51 mission record "$state" "Synthetic monitor" 0 < "$note"
area51 mission show "$state" "Synthetic monitor"
area51 mission show "$state" "Synthetic monitor" 1
```

`mission show` preserves the exact note when redirected to a file or pipe. On a terminal, both `mission show` and `/mission` escape control and non-ASCII characters while preserving line breaks. The first mission write to an earlier supported ledger runs the schema migration before recording the note. Notes are Director-only and remain separate from Archive pages, task approval and inference. Use synthetic notes during qualification.

## Browse the synthetic Archive

From a terminal on the Director host, open the initialized Director's Archive.

```bash
area51 archive browse "$state"
```

Open the printed one-time link in a trusted local browser. Browse exact revisions, including Director-only entries. Open **Proposals** to review a worker's exact Markdown and provenance. Choose **Accept proposal** on the reviewed page to commit an eligible proposal. If a newer revision arrived since review, reopen the proposal. You can also download the exact review to a private location and pass it to `area51 archive accept "$state" "$proposal" "$review"`. Both workflows use the same acceptance transaction.

Choose **Operations Log** for the read-only audit view. Use **More events** to continue through the event pages. An execution link opens that execution's audit events and, for a managed execution, its current lifecycle phase. Refresh it to check a running worker. Use the Director terminal when you need to stop or revoke an execution.

Keep the link private until you open it. The session closes after ten minutes or when you press Ctrl+C in the terminal. Close the browser tab when finished. To browse a separate synthetic fixture ledger read-only, use `area51 archive browse "$state" "$ledger"` with a ledger produced by `area51 poc approve`.

## Measure the installed synthetic Native runtime

Run this optional fixture with the verified installed binary. Use the same source inventory on both hosts and wait for other AREA51 jobs to finish. Preserve the raw log, command exit status, host OS and kernel version, and the independently verified package archive digest and byte count.

```bash
area51 poc measure-native > native-measurement.log 2>&1
```

The fixture creates private synthetic scratch, then starts one first-launch worker, three immediate serial replacements, and two cohorts of two overlapping workers. Package verification reads runtime files before the first launch. The first observation is cache-uncontrolled, and the repeats use the same installation with new workers. The fixture does not flush caches, start provider sessions, or run pressure workloads.

Lines prefixed `Native measurement JSON ` contain JSON. Each successful cohort emits one record per worker and one aggregate record. Use the completion record and zero exit status to identify a complete measurement. Timestamps ending in `_ns` are nanoseconds from one monotonic fixture origin, except process CPU time, which is the sampled process total. Subtract the launch offset from the authenticated `HELLO` and full-probe offsets for startup measurements. The teardown offsets cover forced reap and existing canary checks, then separate scratch removal. Rows report configured guest memory in MiB, guest-reported `MemTotal` in KiB, and process RSS in KiB. RSS snapshots can count shared pages and do not measure total host memory. Each process sample records its RSS source. On Linux, a zero fast RSS counter from `/proc/PID/stat` triggers one bounded read of the more precise `/proc/PID/smaps_rollup` total. CPU time still comes from `stat`. A missing or nonpositive live RSS sample aborts with the process role, PID and sample phase. [Linux kernel process accounting](https://docs.kernel.org/7.0/filesystems/proc.html)

The Director verifies 32 one-byte echo replies per worker in round-robin order. Divide the exact cohort reply count by the recorded echo interval for verified replies per second. The one-second batch limit is checked after each completed echo, and normal broker and helper timeouts are unchanged. Two responsive channels establish a measured capacity of at least two Native workers for this fixture. These observations do not establish cache-cold startup, graceful shutdown, maximum host concurrency, or bulk throughput. If the command cannot confirm cleanup, it reports the retained synthetic fixture path for inspection.

### Qualify the synthetic Codex and Assembly pair

The combined installed smoke exercises this fixture when both pinned optional payloads are present. Run it on Linux and Apple silicon after confirming host headroom and queuing other AREA51 jobs separately. The fixture starts at most two expanded VMMs. Each reserves one vCPU and 768 MiB of guest RAM under the fixture Program’s existing limits. Allow additional host memory for the VMMs and their verified overlays. The standard 30-second per-worker CPU limit, expanded wall alarm, and broker timeouts apply.

The signed `57513f90` packages passed this fixture on Linux and Apple silicon. In a new run, check both observer denials, the Assembly companion’s reap before Codex dispatch, and the crossed-artifact rejection followed by clean scratch and unchanged artifacts. Preserve the raw smoke log for the exact package and host. The pair tests fixed file and socket checks before task dispatch. [Paired hardware evidence](SECURITY_TEST_REPORT.md#reciprocal-codex-and-assembly-sibling-isolation)

## Operator-approved live inference qualification

For an installed managed worker, use the fixed synthetic qualification Assignment. With initialized private state, create its Program and Cell, then generate and review the draft.

```bash
area51 program create "$state" 'Synthetic live-account qualification'
area51 cell create "$state" 'Synthetic live-account qualification' Clamp
area51 auth managed-inference-draft > "$draft"
area51 assign preview "$state" "$draft" > "$assignment_review"
area51 assign approve "$state" "$draft" "$assignment_review"
```

After operator-approved enrollment of a test account, run `area51 auth models "$profiles" qualification` to inspect model choices for that profile. Choose a slug from the first column and review the exact managed destination before using it. Retain a completed turn as evidence for the selected model and review. The example allows three requests with a local confirmed-usage threshold of 4096 tokens. [Managed workspace qualification evidence](AUTHENTICATION.md#managed-workspace-qualification-evidence)

The Responses runtime rebuilds each turn from the approved initial context and the last verified tool exchange. It does not carry a full chat history. Do not rely on a fact mentioned several turns ago to remain in the next request. Keep durable authorized progress in reviewed outputs and checkpoint what a replacement worker actually needs. An older tool result disappearing from the next request is not retroactive deletion from a provider or a reduction in AREA51 disclosure restrictions. Checkpoints and subsequent reviews still require their own authority. [Context and restrictions](ARCHITECTURE.md#product-architecture)

For managed-workspace qualification, record the workspace selected during enrollment and the approved administrator settings. Record the current registration fingerprint before preparing either recipient review.

```bash
area51 auth registration "$profiles" qualification
```

Match that fingerprint to the `Account` field in both the Native and Contractor previews before approval. The profile name is a local label. If the selected registration changes, prepare and review both previews again. Keep the registration fingerprint, the approved package digest and the two Execution IDs together in the qualification record.

```bash
area51 auth managed-inference-preview "$state" "$profiles" qualification "$model" 3 4096 > "$review"
area51 auth managed-inference-approve "$state" "$profiles" qualification "$model" 3 4096 "$review"
area51 auth managed-inference-run "$state" "$profiles" qualification "$model" 3 4096 --accept-provider-usage-without-hard-cap
area51 auth managed-inference-usage "$state"
```

The installed smoke uses `area51 poc managed-inference "$state" "$assignment"` to qualify exact Archive reads with a synthetic HTTPS recipient. It exercises a Director-reviewed `clamp.rs` revision 4 Assignment with one same-Cell Archive grant and a published successor revision. The inference usage command links any acknowledged Archive Markdown sent to that recipient with the request, approval and worker disclosure. The live-account qualification still uses only the built-in fixed Assignment.

For the synthetic managed replacement exercise, set `"replace_output": true` in a `clamp.rs` revision 4 Assignment. Review the exact output selector in `area51 assign preview` and approve it through the ordinary Assignment workflow. `area51 poc managed-inference "$state" "$assignment"` exercises one recipient review that omits the editing tools and one that permits them. The latter includes a reread of the exact output after a verified write. Review the new recipient surface before using it with an earlier approval. Inspect the editing execution in `area51 log "$state" --execution "$execution"` for its final artifact and request events.

The reviewed editing surface also allows a patch on the exact granted output. The agent must supply the confirmed output SHA-256, a unique UTF-8 text match, and its replacement. A stale base, repeated match, missing match or result outside the byte bound denies the operation. The broker verifies the replacement receipt from the guest before it can publish the artifact.

To exercise the checked Clamp component, include `"component_check":"clamp-const-v1"` and `"replace_output":true` in a synthetic `clamp.rs` Assignment. Review and approve it, then run `area51 commission "$state" "$assignment"`. The preview states the required check and compiler profile. The deterministic worker corrects a failed first check, and `area51 log "$state" --execution "$execution"` shows the final passed check and artifact under the same source SHA-256. Review and provision checked Assignments as independent root runs. The installed `poc managed-inference` command separately exercises the HTTPS recipient review and stale-pass denial using revision 4.

For a synthetic `invert.rs` Assignment, select `"component_check":"rustc-typecheck-v1"` and `"replace_output":true`. Ordinary commissioning uses the pinned guest compiler for Rust metadata and reports pass or fail. The Operations Log binds the preset and the passing SHA-256 to the exact published output. Use the separate Assembly workflow to verify that the compiled components work together.

The approval is single-use. The account must be authorized for the test, and the provider can consume more than the local threshold in one response. The Operations Log records reservations and confirmations. The usage command reports confirmed tokens and interrupted requests with unconfirmed usage. The installed three-Cell smoke uses isolated fixture credentials and a synthetic HTTPS endpoint. Live managed account qualification remains pending.

### Prepare the fixed Codex Contractor qualification

Use a separate private Director state, and create the Program `Synthetic live-contractor qualification` and Cell `Clamp`. Generate and approve Assignment 107 from `area51 contractor live-draft`, then separately review and approve it through `area51 contractor preview "$state" 107` and `area51 contractor approve "$state" 107 "$contractor_review"`.

Use the selected profile's available model and review the exact one-request destination and body.

```bash
area51 contractor live-preview "$state" 107 "$profiles" qualification "$model" 4096 > "$review"
area51 contractor live-approve "$state" 107 "$profiles" qualification "$model" 4096 "$review"
area51 contractor live-run "$state" 107 "$profiles" qualification "$model" 4096 --accept-provider-usage-without-hard-cap
area51 auth managed-inference-usage "$state"
```

Use these commands for an explicitly approved qualification account. Credential loading and the Responses request occur in the Director's host process. The isolated app-server receives the validated structured artifact over its broker channel. The local threshold can be exceeded within the single request. The Director ledger records actual usage when a valid completion arrives, and the broker withholds the artifact when the threshold is exceeded.

Run `bash ops/smoke-inference.sh` first to verify the dispatch gate with no real account. For live qualification, use an authorized ChatGPT test account and the local desktop on the Director host. Use private, owner-only paths outside the checkout for `ledger`, `profiles` and `review`, set `bundle` to the built bundle, and choose a `model` allowed for the test account. The example uses three requests and a 4096-token local threshold. The provider can consume more than the threshold in one response.

```bash
area51 auth enroll "$profiles" qualification
area51 poc live-subscription-init "$ledger"
area51 auth inference-preview "$ledger" "$profiles" qualification 106 "$model" 3 4096 > "$review"
```

Review the synthetic source, recipient and limits in the preview before saving the exact approval. This run uses the selected provider account and sends the synthetic prompt to OpenAI.

```bash
area51 auth inference-approve "$ledger" "$profiles" qualification 106 "$model" 3 4096 "$review"
area51 poc live-subscription "$bundle/runtime" "$bundle/area51-worker" \
    "$ledger" "$profiles" qualification "$model" 3 4096 \
    --accept-provider-usage-without-hard-cap
area51 poc inference-usage "$ledger"
area51 poc artifacts "$ledger"
```

The run requires a current access token and uses each approval once. A canceled or interrupted request may be unconfirmed. Inspect the recorded usage before deciding whether to approve a fresh run. When qualification is complete, `area51 auth signout "$profiles" qualification` removes local credentials and reports the revocation outcome. [Authentication workflow](AUTHENTICATION.md)
