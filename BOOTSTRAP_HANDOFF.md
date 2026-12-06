# Bootstrap handoff

## Linux operator manual

Include [area51(1)](docs/man/man1/area51.1) with the release evidence when handing over AREA51. Open the manual from the checkout with `man -l docs/man/man1/area51.1`. It walks through a fresh synthetic Assignment and covers the Director console, command reference, live account approvals, backup, and recovery. For `man area51` lookup in a Linux user's account, the manual includes the command to copy it into the personal manual tree. The page is a separate handoff artifact and works with the signed installation.

For the signed `04aa4ec2` candidate, the separately verified manual has SHA-256 `771acd95f225ef5d0cba9dc0d7351341e093a287f4e6393da4b5c416eb370a7e`. Both modes of `man` lookup showed the same content. The handoff copy and verification manifest are retained under `target/area51-final-04aa4ec2/linux-manual-retry1`. [Manual verification](SECURITY_TEST_REPORT.md#linux-manual-for-the-signed-candidate)

The checkout contains development code and build instructions. `area51 init` establishes a synthetic Director identity for the current local OS account in a separate private state directory. The synthetic smoke signs its packages with ephemeral test keys. An approved Linux test profile completed live native and Contractor inference, refresh and sign-out with synthetic workloads. Production publisher key provisioning, operational account enrollment and protected deployment approval remain pending. Keep runtime installation on dedicated test hosts and use synthetic workloads during qualification. [Linux account evidence](SECURITY_TEST_REPORT.md#managed-contractor-responses-recipient)

Before protected use, independently review the trusted binaries, source and configuration. Establish dedicated service identities and protected storage outside the checkout. Bind explicit Director approval to current conformance evidence. Revoke obsolete bootstrap credentials, end old access sessions, and remove builder permissions. Review backup and crash handling and validate the actual installed deployment. A handoff script cannot establish that earlier broad access left no retained copy.

## Rehearse the deployment review

Install a publisher-signed synthetic package. Use the public key obtained independently of that package. Initialize a private Director state and collect fresh measurements with `area51 conformance record "$state" native`, then repeat for `codex` and `assembly`.

Use a distinct synthetic review key and keep its private part with the reviewer. Save the preview in a private directory. Compare the source and package fingerprints, selected Director, host and three profile records with the deployment under review before signing the exact file.

```sh
area51 handoff preview "$state" "$publisher_public" "$reviewer_public" > "$review"
area51 handoff sign-synthetic "$reviewer_private" "$review" "$signature"
area51 handoff verify "$state" "$publisher_public" "$reviewer_public" "$review" "$signature"
```

Run verification with the installed executable and independently supplied public keys. It verifies the publisher receipt, rechecks the installed inventory and current evidence, and compares the exact signed preview. Generate a new review when a package, Director or required profile record changes. Store the signed record with the reviewed release evidence. The verified record has synthetic scope. Protected operation remains disabled.

The signing command checks the private key against the reviewer public-key fingerprint in the exact preview before writing a signature. If the wrong key was selected, return to the reviewed preview and use the matching key. A rejected signing attempt creates no signature.

On the installed deployment, rehearse a separate Director approval for the selected profile after verifying the reviewer signature. Both commands recheck the installed inventory and current conformance evidence.

```sh
area51 handoff approve "$state" native "$publisher_public" "$reviewer_public" "$review" "$signature"
area51 handoff verify-approval "$state" native "$publisher_public" "$reviewer_public" "$review" "$signature"
```

The synthetic approval expires after one hour and binds the local Director, selected profile and exact signed handoff. Use a new review if any bound conformance record changes. Record the result of `area51 admission "$state" native` alongside the rehearsal. The expected result remains a denial because the deployment evidence has synthetic scope.

For an installed release that includes the Native qualification rehearsal, collect and sign its separately scoped record. Use the same independently selected publisher and reviewer public keys.

```sh
area51 handoff candidate record "$state"
area51 handoff candidate preview "$state" "$publisher_public" "$reviewer_public" > "$candidate_review"
area51 handoff candidate sign "$reviewer_private" "$candidate_review" "$candidate_signature"
area51 handoff candidate approve "$state" "$publisher_public" "$reviewer_public" "$candidate_review" "$candidate_signature"
area51 handoff candidate run "$state" "$publisher_public" "$reviewer_public" "$candidate_review" "$candidate_signature"
```

The rehearsal rechecks the signed deployment and current Director approval before launching the installed Native helper and before sending the fixed synthetic task. It uses a fresh private state and a deterministic local provider. Save the terminal outcome with the qualification evidence. The candidate command covers only the fixture and leaves protected admission closed.

Use `area51 handoff candidate revoke "$state"` to remove the candidate approval. Each reapproval is a fresh issuance. The runner checks the original issuance after worker reap and during publication. The revoke command waits for the Director lock, so a run already holding that lock may finish its current operation first.

## Verify retained synthetic evidence

The qualification runner retains the signed handoff, publisher receipt, package inventory, exact Native, Codex and Assembly conformance records, and the two public keys in the private `handoff/` evidence directory. After uninstall, an AREA51 executable with the archived verifier can validate those files independently of the installed deployment.

```sh
area51 handoff verify-archived "$evidence_dir/handoff" "$publisher_public" "$reviewer_public"
```

Supply the public keys you trusted for the review. To authenticate the retained archive bytes alongside the handoff for one host, use the package verification command.

```sh
area51 handoff verify-archived-package \
    "$evidence_dir/handoff" "$archive" "$publisher_public" "$reviewer_public"
```

The qualification runner verifies the retained archive and handoff before recording success. Use live handoff verification for the current deployment, state and profile evidence.

To verify both retained archives and confirm the two signed handoffs describe the same reviewed source and policy, supply both archives and both pairs of trusted keys.

```sh
area51 handoff verify-archived-pair \
    "$linux_evidence/handoff" "$linux_archive" "$linux_publisher" "$linux_reviewer" \
    "$macos_evidence/handoff" "$macos_archive" "$macos_publisher" "$macos_reviewer"
```

The verifier reads the archives directly, up to 1 GiB each. Keep each run's `final-phase`, `exit-status` and logs beside the signed material for review of the actual qualification.

## Verify the protected publisher receipt

Run `area51 package verify-installed-protected <trusted-publisher-public-key> <absolute-prefix> <reviewed-release-sha256>` from a trusted AREA51 executable. Select the publisher key and the SHA-256 of the exact reviewed `.area51-release` bytes independently from the installation under review. The verifier requires the protected release and manifest purpose markers, authenticates the native platform and publisher metadata, and verifies the installed files while holding the generation lease. This checks publisher scope and inventory. Deployment qualification still requires independent review and current authority.

After checking the installation from a trusted verifier, run the intended installed executable with `admission verify-runtime <trusted-publisher-public-key> <reviewed-release-sha256>`. This rechecks the signed publisher inventory and binds it to the exact Native runtime files under one installation lease. Both operations are diagnostics. The live admission gate still requires verified conformance and run authorization.

## Probe a separately selected deployment authority

`area51 admission authority-probe <trusted-authority-public-key> <deployment-sha256> <network-scope-sha256>` exercises the live response protocol. Supply the raw 32-byte Ed25519 public key and both digests from independent custody. The probe emits a single JSON line. The authority reviews the exact deployment and network scope against its current records before replying. Keep the signing key outside the verifier and worker environments.

The signed bytes are the ASCII text `AREA51 deployment authority response v1` followed by a NUL byte, the exact challenge line including its newline, and the positive decimal epoch followed by a newline. The verifier takes one newline-terminated JSON response containing the integer `epoch` and the lowercase hexadecimal Ed25519 `signature`. It checks the signature and host clock continuity within 120 seconds of issuing the challenge. The probe authenticates the issuer's answer for one session. Protected commissioning still requires qualified deployment evidence, current authority on the normal launch path, and exact Director approval for the Assignment and inference destination.

### Connect the independent issuer using the v1 protocol

The deployment operator provides the issuer, its policy records and the trusted supervisor. The supervisor establishes one connected Unix stream for the commissioning process and passes the local endpoint as an open descriptor numbered 3 or higher across exec. Pass that exact number with `--authority-fd <descriptor>` immediately before the provider-usage consent flag on `commission protected-run`. Transfer the endpoint exclusively to AREA51 and close the supervisor's duplicate. AREA51 sets the endpoint nonblocking and marks both its copy and the inherited descriptor close-on-exec. The issuer keeps its peer open for the run, sends exactly one response per challenge and leaves the stream idle between responses. Each response is at most 256 bytes including its newline. The verifier treats closure, silence or unsolicited data as an unavailable authority.

The reviewer public key pinned in the signed deployment review also verifies the live response. Keep the matching signing key and the issuer's current policy and epoch records in custody separate from the installation, Director state and everything that can restore them. Keep the publisher key under its own custody. The issuer checks each challenge against independently held records before signing.

- Match `deployment_sha256` to the exact current signed deployment review and `network_scope_sha256` to that deployment's approved current network scope. Check broader current routing and resolver policy through the custodian's own observations.
- For commissioning, require purpose `protected-native-disclosure-review-v1` and match `disclosure_sha256` to the exact authorized Director activation, including the issuance and execution binding appropriate to that stage. Refuse a crossed or revoked activation or an unexpected stage.
- Check `operation.boundary` and `operation.payload_sha256` together. At `worker-start` the digest covers the exact inference recipient review, at `inference` it covers the exact outbound request body, and at `publication` it covers the exact artifact bytes. The challenge contains the digest. Use independently trusted evidence to decide whether that digest is authorized for the specific operation. Withhold the signature if that evidence is unavailable.
- Check that the challenge nonce is fresh and that the active epoch still equals the one authorized by the signed review. Invalidate the prior epoch when the continuity or restore policy requires it. Refuse the exchange if current policy, revocation, network or epoch records are unavailable. Return the current epoch and signature only with a fresh verified decision on that exact challenge.

### Issue one reviewed v1 response

On the separate custodian host, `area51 authority issue <absolute-custodian-directory>` reads one exact commissioning challenge from stdin and writes the signed response to stdout. Route those streams through the trusted supervisor. Before exec, configure stdout as the exclusive write endpoint of a dedicated pipe with `O_NONBLOCK` already set. The issuer rejects a blocking pipe, terminal, socket or regular-file sink and leaves the inherited descriptor flags alone. The command requires a commissioning operation and accepts no approval, epoch or key override from the relay. The issuer handles one challenge per invocation.

Use a local owner-only directory with mode 0700 and singly linked regular files with mode 0600. Install these records through the independent custodian workflow.

| Record | Required contents |
| --- | --- |
| `policy.json` | Purpose `protected-native-authority-policy-v1`, Boolean `active`, positive integer `epoch`, Unix second `valid_until`, and the exact lowercase hexadecimal `deployment_sha256`, `network_scope_sha256` and `reviewer_key_sha256`. The key digest is SHA-256 of the raw 32-byte Ed25519 public key. |
| `approval.json` | Purpose `protected-native-authority-approval-v1`, current `epoch`, Unix seconds `approved_at` and `expires_at`, and the exact reviewed `challenge` object. The interval is at most 120 seconds. |
| `reviewer.pkcs8` | The corresponding unencrypted PKCS#8 Ed25519 key in the protected custodian keystore directory. |

Treat the incoming challenge as a claim. Create the approval only after comparing its exact nonce, scope, operation and payload against independent current evidence. Before updating or revoking either record, the custodian writer takes an exclusive `flock(LOCK_EX)` on an opened descriptor for the same directory. Hold that lock while replacing or removing records and syncing the directory. The issuer acquires the same lock without waiting and holds it through the atomic response write. It checks current approval before each write attempt. Output backpressure gets at most two seconds of retry time before the issuer fails and releases the lock.

The issuer durably creates `used-<nonce>` before attempting to sign. An existing marker, commit failure or unavailable policy produces no response. Keep markers across restarts. If a signing or response write fails after consumption, review a fresh challenge. Local filesystem durability does not protect a custodian whose own records and keys can be rolled back together. The deployment still requires separate restore-domain custody and a current, independently verified deployment policy.

## Verify a reviewed Native deployment

From the installed protected candidate, use `admission qualification-input <trusted-publisher-public-key> <reviewed-release-sha256>` to capture the current runtime binding, clocks, local network scope digest and required check names. Record passed observations only after running the actual tests. The input record makes no pass claims. Use `admission preview-deployment <state-directory> <trusted-publisher-public-key> <trusted-reviewer-public-key> <reviewed-release-sha256> <qualification.json> <network-scope-sha256> <epoch>` to render the exact review for the independent signer. The preview verifies the current installed runtime, matches the qualification to it, and checks the local scope before writing the review.

The current v2 scope digest binds host IP interface addresses, masks and flags, observed IPv4 and IPv6 default forwarding rows, and the default resolver configuration file. It does not continuously track routing events, cover all routing policy or bind per-service DNS. A route changed and restored between samples can leave the same digest. The authority custodian still verifies the broader current network policy and authorized inference route before signing. [Lifecycle evidence](SECURITY_TEST_REPORT.md#network-and-lifecycle-revalidation-without-host-changes)

Run `area51 admission verify-deployment <state-directory> <trusted-publisher-public-key> <trusted-reviewer-public-key> <review.json> <signature> <qualification.json>` from the intended installed executable. Select the publisher and reviewer keys independently. This workflow uses the reviewer as the authority custodian for the current epoch and network scope. The reviewer must validate the qualification evidence and current deployment policy independently before signing or answering the live challenge.

The `protected-native-deployment-v1` review binds the canonical Director state and identity, service UID, policy, both signing-key fingerprints, protected publisher receipt, qualification digest, network scope and epoch. Supply its detached Ed25519 signature as 64 raw bytes. The signed message is `AREA51 protected Native deployment review v1` followed by a NUL byte and the exact canonical JSON line. The `protected-native-conformance-v1` qualification binds the Native runtime configuration digest, observed host clock and required check set. Both records use compact UTF-8 JSON followed by one newline. AREA51 rechecks the Director ledger origin, signed installation, conformance and response freshness after receiving the authority response. The command reports verified deployment evidence.

To rehearse exact disclosure approval, use `commission protected-preview` with the state, Assignment ID, inference approval ID and signed deployment review digest. Review the exact output and give that file to `commission protected-approve` with the same arguments. `commission protected-verify` checks the saved activation, and `commission protected-revoke` removes the activation for the selected Assignment. Pass the Assignment and inference approval IDs to `admission verify-deployment` to recheck that activation during the authority exchange.

An optional execution ID checks the approval bound to that specific still-active execution. With no execution ID, the verifier requires an unused approval. To exercise the supervisor channel during verification, append `--authority-fd <descriptor>` to `admission verify-deployment`.

The protected Native path uses `assign protected-preview` and `assign protected-approve` for the Assignment, `auth protected-inference-preview` and `auth protected-inference-approve` for the exact account and recipient, and the Director activation commands above. `commission protected-run` uses those records, the signed deployment review, the inherited authority channel and explicit provider usage consent. This path requires qualified protected deployment evidence. The retained synthetic packages are suitable for testing the synthetic workflow and remain ineligible for protected commissioning.

Each protected inference preview carries a fresh issuance. The exact approved preview binds one execution. To retry, preview and approve the recipient again and create a new Director activation for that approval ID. Revocation durably stops the execution bound to the selected protected activation before deleting its receipt. Revocation waits for short-lived shared leases already in use. Previously transmitted bytes remain subject to their original recipient controls.

## Independent MVP review checklist

The latest paired synthetic qualification is `112abb46`. Both hosts passed the full installed smoke with the repaired egress test and protected-format Native rehearsal. Both signed archive families verified against captured runner pins. Use `target/area51-final-112abb46/portable-review/area51-112abb46-review.tar`, SHA-256 `47bb500526724d4097d3c2d5ddc1166447169fbc67a66d38c3b624004cc98c5f`. The unsigned review manifest has SHA-256 `5ac4edf51162fb4ae83ae67578ab79854b4aefca53d30ed8835cb33888990c64`. The archived evidence index also replayed exactly from a fresh extraction. The reviewer must identify the exact archives and their scope in a separate decision. The short checklist at `target/area51-final-112abb46/START-HERE.md` keeps that review separate from the account and operational decisions. [Exact signed pair and measurements](SECURITY_TEST_REPORT.md#verified-112abb46-pair)

The preceding paired synthetic qualification was `0ebd3bff`. Both hosts passed the full installed smoke and protected-format Native rehearsal. Its first Linux attempt remains separately preserved as a failure. [Prior matched evidence](SECURITY_TEST_REPORT.md#matched-successor-pair-verified)

The preceding portable packet is `target/area51-final-0ebd3bff-retry1-pair/portable-review/area51-0ebd3bff-review.tar` with SHA-256 `bbc9dc1d0bf146aee81545655aa2a27efbd0cfbd2aa2e4e901746214374017eb`. Its recorded results apply to that exact source and archive set. Both portable packets contain `REVIEW-START.md`. Use the procedure with independently obtained public pins, and do not sign a verdict into the bundle.

For the shortest route through the review and the remaining decisions, start with `target/area51-final-0ebd3bff-retry1-pair/START-HERE.md`. The handoff note is separate from the immutable portable packet.

The current supplement index at `target/area51-final-0ebd3bff-retry1-pair/supplemental-review/evidence-index.sha256` has SHA-256 `39476af4483d0dc9d11829d3f6ee8b837f1a2ee8c6aa42702e0cdd733e1983de`. Verify it from the checkout root and verify nested evidence manifests in their own directories. It covers the same-source Three Locks repeat, Linux manual, archive crossing checks, seven protected-entry and 30 ordinary conformance denials per host, and offline Linux account staging. [Supplement scope and limits](SECURITY_TEST_REPORT.md#successor-release-and-admission-denial-checks)

The separate `target/area51-final-0ebd3bff-retry1-pair/supplemental-review/backup-evidence-index.sha256` index has SHA-256 `bf3786e91acfd92d265af5ef27daa404632b97c59f91a0cdea2c82f1da45200e`. It binds the two-generation recovery repeat in both directions, Linux ciphertext-integrity denials and the Linux two-UID KVM fixture. These are synthetic recoveries. Use the operational custody checklist separately. [Backup scope and results](SECURITY_TEST_REPORT.md#successor-synthetic-backup-custody)

The existing `04aa4ec2` first-use installation and portable packet remain available. Both hosts passed their full installed smoke and protected-format Native rehearsal with the same source. Both signed archive families and the portable review bundle verified against captured runner pins. The bundle is `target/area51-final-04aa4ec2/portable-review/area51-04aa4ec2-review.tar`, SHA-256 `c555489da6009674f1ef3aab6ea8ba7bb38db68922e5a66fe642f88d7afea227`. Start with `REVIEW-START.md` after authenticating the tar. Use the [portable review procedure](docs/verification/current-release/README.md) with independently selected pins. From that candidate directory, the exact unsigned review manifest is `independent-review/review-evidence.sha256`, SHA-256 `d892d4a7fdce6de999665aa9c1d24e7110dd130072abacf8d46aa4e75871732b`. [Paired measurements and results](SECURITY_TEST_REPORT.md#verified-04aa4ec2-pair)

For the already frozen `04aa4ec2` tar, clarify the embedded instruction to record a decision in the review draft. Copy that draft to a separate location and complete and sign the copy. Editing the archived template invalidates the review inventory. Use the current portable review procedure for the eight platform-specific public trust filenames and the decision bindings. The original tar bytes remain unchanged.

The small companion `target/area51-final-04aa4ec2/review-followups/area51-04aa4ec2-followups-review.tar.gz` collects the later checked evidence without duplicating or changing the primary tar. Its SHA-256 is `490899bd7fff8954ba2eac9d446681468d95299cd6c713ef457a549a51029859`. After authenticating the outer digest, review `FOLLOWUPS.md` and verify `FOLLOWUPS.sha256`. Use `target/area51-final-04aa4ec2/review-followups/independent-decision-template.md` as a separate unsigned starting copy, SHA-256 `1954cd7d0739d4e5162f0df50ed7dc7c7a0985c268963d02d6f4bf069de9b776`. It names both exact bundles. No operator decision is included.

Review the follow-up tests separately from that frozen packet. From the checkout root, run `sha256sum -c target/area51-final-04aa4ec2/supplemental-signed-checkpoint/manifests.sha256` and `sha256sum -c target/area51-final-04aa4ec2/lifecycle-checkpoint/manifests.sha256`. Where an entry is another manifest, verify it inside its own directory. These indexes have SHA-256 `4471c7529d6b88be9e8613f1774b035b64b08e38d8ed8abb91cde12f143a3745` and `5bf2a7339565377bfb8d2b7d3fb7e5e1864afd9c1c34cf6d2bbdf81290fe20fb` respectively. The first includes backup, browser, profile and checkout controls, the manual, and the separately identified Clearance fixture. The second includes both read-only lifecycle preview runs, the disposable Linux route observer, and the failed preparations. Neither index is a reviewer signature or proof of physical host transitions. [Current supplemental report](SECURITY_TEST_REPORT.md#signed-release-crossing-denials)

The previous paired candidate `0d32ca87` remains historical evidence. Its portable bundle at `target/area51-final-0d32ca87/portable-review/area51-0d32ca87-review.tar` has SHA-256 `c9f818523b1859249e292b1545aab540cb86b96ce8aa27376aef4386dca1bc31`. Its independent-review manifest has SHA-256 `488c5635493487c864ab9c6a9a95f77985804658174dcf5c3b4868d20d8a1e4f`. [Prior paired release and Three Locks](SECURITY_TEST_REPORT.md#verified-0d32ca87-pair)

After independently authenticating the outer tar and both package families, run the [raw-log replay helper](docs/verification/replay-0d32ca87-evidence.sh) with `sh docs/verification/replay-0d32ca87-evidence.sh /absolute/extracted-review /absolute/new-output`. The helper checks the frozen source and review manifests, runs the exact frozen raw-log checker, and compares the resulting index byte for byte with the archived index. The rehearsal used captured runner pins. It is not the independent reviewer decision.

Both `0d32ca87` synthetic handoffs retain the signed sequence-2 receipts from the tested upgrade. The archived verifier uses those receipts to review the exact archive bytes. A fresh signed install needs initial release metadata and its signature from the authorized publisher. An upgrade using the retained successor receipt requires its exact signed predecessor already installed. [Signed installation procedure](INSTALLATION.md#install-the-synthetic-package)

The prior `73546aad` candidate remains available as a [portable historical review bundle](docs/verification/REVIEW_BUNDLE.md) at `target/area51-final-73546aad/portable-review/area51-73546aad-review.tar`. The bundle SHA-256 is `ef9833c4ac74d14712b44fc16b37c33c44f36b1d533270f718b29c44bc99a360`. It contains 229 inventoried files including its four archives, frozen source, signed evidence from both hosts and Linux manual. Obtain the expected digest, public trust pins and verifier independently before use. [Bundle verification](SECURITY_TEST_REPORT.md#portable-independent-review-bundle)

The supplemental protected entry evidence was executed after the portable bundle was created. From the checkout root, verify `target/area51-final-73546aad/protected-entry/evidence.sha256`, SHA-256 `897307e6d0b3d9c0b75e988fdf60091c9becc322a4bcb72e3830dea82580c0ef`. Both freshly installed protected-format packages denied seven exact entry attempts and sent no authority bytes. [Scope and outcomes](SECURITY_TEST_REPORT.md#current-signed-protected-entry-checks)

For the previous `73546aad` paired evidence, run `sha256sum -c independent-review/review-evidence.sha256` from `target/area51-final-73546aad`. The expected manifest SHA-256 is `e709621affe9349990b0d700946380e4d96b31dc34c866ffac401b09538ce56b`. Review the four archive digests and six profile records in `independent-review/review-bindings.json`, using public trust pins obtained independently. Both installed hosts passed. The Mac evidence includes a live ordinary managed worker after the former five-second limit and verified worker exit after Director termination. The accompanying [Linux manual](docs/man/man1/area51.1) is verified separately. [Previous paired evidence](SECURITY_TEST_REPORT.md#verified-73546aad-pair)

From the checkout root, run `sha256sum -c target/area51-final-73546aad/supplemental-evidence.sha256` to check the seven verification manifests. The expected overall manifest SHA-256 is `f7af8645b0b926311c2e49a0c5676dd184c661308b4a015e81db80e9f1910edf`. Then run `sha256sum -c` against each listed manifest to verify its entries. This supplement covers the Linux manual and first use, Three Locks on both hosts, the signed Mac upgrade and conformance invalidation, and offline Linux managed-workspace staging. The account fixture made zero provider requests. [Supplemental outcomes](SECURITY_TEST_REPORT.md#verified-73546aad-pair)

From the checkout root, run `sha256sum -c target/area51-final-73546aad/checkout-ingress/evidence.sha256` for the signed installations' separate checkout validation results. The manifest SHA-256 is `a01e2ef8d8ff52884fa389d9aba380ae8bb6935864ca0030f7fe920884bd1432`. [Scope and outcomes](SECURITY_TEST_REPORT.md#installed-checkout-ingress)

From the checkout root, run `sha256sum -c target/area51-final-73546aad/browser-source-scope/evidence.sha256` and verify its `inputs.sha256` entry separately. The main manifest SHA-256 is `bef064cda2025f28c5e59b29bd1412a86e31267a1903e3e84112b5bbc8ec9fa9`. This evidence covers the selected Program view on both signed installations, including the effect of unrelated source changes and denial of source mutation routes. [Scope and outcomes](SECURITY_TEST_REPORT.md#installed-program-browser-source-scope)

For the separate volatile backup verification, check `target/area51-final-73546aad/volatile-backup/evidence.sha256` from the checkout root. Its SHA-256 is `05f18cb58b0f05f0dcea77c9cd336eddec52209751d2eae368e6d58e52a5c008`. Check `installed-members.sha256` and `linux-inputs.sha256` in that evidence directory separately. The supplement covers a trusted distinct-UID Linux guest exchange and peer denial on both installed hosts. [Scope and outcomes](SECURITY_TEST_REPORT.md#installed-volatile-backup-recovery-and-peer-checks)

Check `target/area51-final-73546aad/portable-backup/evidence.sha256` from the checkout root for exact Mac-to-Linux and Linux-to-Mac recovery. Its SHA-256 is `1589d3042f3cc7c91e3f7bcb84f64f037d234120a262fff86376157429e32c46`. Both hosts recovered two authentic generations with scope preserved, and rejected a valid predecessor under the successor's digest. The input files were synthetic and the temporary keys were removed. [Scope and outcomes](SECURITY_TEST_REPORT.md#installed-two-way-sealed-backup-recovery)

The previous paired candidate `c1f08e66` remains available for historical review. From `target/area51-final-c1f08e66`, run `sha256sum -c independent-review/review-evidence.sha256`. The expected manifest SHA-256 is `557e9e24003a3014f97dd4a6e6edd42ad08013db1d26f9dd05d89733a5f25851`. The draft in that directory binds all four exact archives, the six profile records and the raw evidence. Apply the review steps below with separately obtained trust pins. The supplemental Mac repository proof includes both its initial watchdog failure and its successful retry. [Paired evidence](SECURITY_TEST_REPORT.md#verified-c1f08e66-pair) · [Mac repository evidence](SECURITY_TEST_REPORT.md#apple-silicon-three-locks-watchdog-observation)

The verified successor `c532da99` has a 100-entry reviewer packet in `target/area51-final-c532da99/independent-review`. From `target/area51-final-c532da99`, run `sha256sum -c independent-review/review-evidence.sha256`. The expected manifest SHA-256 is `51f930bde93c627e0ff9a85826d9dcd5fc8772270f77b611a6937baf1b35f814`. The packet binds the four exact archives, six profile records, raw-log index and repeat pair verification. It includes a draft for the independent reviewer to complete with separately obtained trust pins. The scope remains synthetic qualification. [Exact successor evidence](SECURITY_TEST_REPORT.md#verified-c532da99-pair)

Review matching Linux and Mac source `e31aff5e098e901c7dd343aee219702e58d05644ff366e10776b64c4d27b1b0b` from transfer SHA-256 `d70537a5165da9722174102d9a934a1603782d69cf151aec78be2aecb167ed12`. Both hosts completed the qualification. The collector authenticated both synthetic handoffs and protected-format rehearsal archives under policy 11 using its captured runner keys. [Paired evidence](SECURITY_TEST_REPORT.md#verified-e31aff5e-pair)

| Host | Synthetic archive SHA-256 | Protected-format rehearsal archive SHA-256 | Installed smoke |
| --- | --- | --- | --- |
| Linux x86-64 | `6854700b25b14268e5a638beabba4d0a36963672ae941f701f557e5a0e57d083` | `cbd4cc57b9f543742c1339860d7f82b5d459610579ec92f5b220f28ef04b6771` | 354.31 s, exit 0 |
| Apple-silicon macOS | `7cd6fc8d8ce09dee60e2142726b9f6c9b591660ac3c6a67e506afa55a3ca0baf` | `db9cedc5dc525ce09f194c3244736a3f97332128611a3f4c23ae80c415b4b734` | 1,003.30 s, exit 0 |

From `target/area51-final-e31aff5e`, run `sha256sum -c review-evidence.sha256` to check the 92 bound evidence entries. The manifest SHA-256 is `d124c5563a6c8103c37154b0c70df84ba9198de1fd3caea366635d3a0116e192`. `review-bindings.json` lists the policy, hosts, synthetic Director identities, six signed profile records, archive receipts and trust fingerprints. Review `pair/host-outcomes.tsv`, both pair verifier logs, and `mvp-evidence-index.json` against the raw evidence. Also run `sha256sum -c focused-review.sha256` for the 11 snapshot checks and the corrected cancellation evidence on both hosts. Its SHA-256 is `04321a99abd4763434d72aea44f8ffda93d8b9ba2cdd4f5ae945fd95d38ea6c8`. Obtain trusted pins through independent custody before recording a decision. Protected activation requires its own current deployment review.

From the checkout root, run `sha256sum -c target/area51-final-e31aff5e/supplemental-evidence.sha256` to verify the additional first-use, protected-entry, and signed-out Claude checks. The supplement also identifies the earlier Linux browser and two-UID backup evidence. Its SHA-256 is `3a86d9398c817be2955b8eb09addbb5aa4e6f57fe992363fa8af2b0f3b10fca0`. Read the companion `supplemental-scope.md` before applying each result to a deployment decision.

From the checkout root, run `sha256sum -c target/area51-final-e31aff5e/checkpoint-chrome.OF695o9t/evidence.sha256` for the separate Linux Chrome and real Native checkpoint restoration evidence. The manifest SHA-256 is `a09bfa94a75687f14e06ba701580062da25464723509af6825f6e4560dabd0e6`. Review `final-verification.log` and the two earlier fixture failures. [Test scope](SECURITY_TEST_REPORT.md#authenticated-checkpoint-rendering-and-recovery-in-chrome)

1. Compare the portable source fingerprint, archive SHA-256, platform, and policy in each signed handoff with the planned release. Run the archive pair verifier with public keys obtained through the agreed trust channel.
2. Confirm both hosts recorded exit zero and phase `complete`. Read the commands and smoke logs for installation, the isolated three-Cell workflow, Assembly acceptance, and teardown. Check that each handoff retained separate Native, Codex, and Assembly conformance records for the recorded Director and host.
3. Check denied access, staging, delegation, revocation, and crash recovery against the tested scenarios. Read the adversarial matrix for cases with partial coverage. Check the live Linux evidence separately for the selected account, reviewed destination, confirmed usage, and published artifacts. [Adversarial matrix](SECURITY_TEST_REPORT.md#mandatory-adversarial-verification-coverage)
4. Record the reviewed package digests, evidence date, any unresolved gaps, and your conclusion. Record protected deployment approval only after reviewing the installed controls and current deployment evidence. Physical host-transition drills are scheduled separately after MVP.

For a review decision, record the source fingerprint, all four archive SHA-256 values, the policy version, reviewer, date, the checked evidence paths, and the decision for that exact scope. List unresolved settings or observations explicitly. The renewed live account run has its own source and recipient approvals and should be reviewed alongside this synthetic baseline, with the different source and account scope recorded. [Linux live evidence](SECURITY_TEST_REPORT.md#renewed-linux-live-native-and-contractor-qualification)

Paired candidate `f001cfb778d5aaa67ca80b03a2d7aa485e36e94d0075df78bdfc615106fca357` stopped at release tests on both hosts before the installed smoke. Preserve those failures under `target/area51-final-f001cfb7` for review. Its compiled source matches the independently recorded signed `63286250` Linux pilot. The pilot and each paired candidate have separate source and release identifiers. [Paired candidate failures](SECURITY_TEST_REPORT.md#first-full-post-pilot-paired-candidate) · [Linux pilot evidence](SECURITY_TEST_REPORT.md#three-locks-linux-live-pilot-pass)

Paired candidate `bebb17eb5cbd1bc3e8808ed8da5634e53ad46ac2365fbe89c9501fc3fbee941e` passed both release suites, then both hosts stopped before installation because the smoke's disposable source copy omitted the pinned Three Locks fixtures. The records under `target/area51-final-bebb17eb` retain both exit statuses and the exact pre-install reproduction. The successor reconciles its copy with the checked source inventory and runs the source probe before building. [Corrected release preflight and smoke failure](SECURITY_TEST_REPORT.md#first-full-post-pilot-paired-candidate)

The earlier passing `9a43ce12` baseline remains at `target/fork-mvp-9a43ce12-collected`. Its 63-entry manifest SHA-256 is `b13f7ade96e64f5de81dd1fb53353850987c92285916a879b2beac48e25a20b6`. [Prior installed evidence](SECURITY_TEST_REPORT.md#parallel-implementation-batch-preflight)

The earlier matching `6962a332` baseline remains under `target/area51-final-6962a332`. Its 92-entry review manifest SHA-256 is `0bbc054327d8798cdb8f81f315ea4f0cea09b0144aa25c02ab31d8a39448b510`. [Earlier paired evidence](SECURITY_TEST_REPORT.md#first-full-post-pilot-paired-candidate)

The previous matching `7bafd25b` baseline remains under `target/area51-final-7bafd25b`. Its 92-entry manifest SHA-256 is `811b62122b20352abb981311b9fabcf1eee253dc9af8e12270bb93aa5d8d8a32`. [Prior paired evidence](SECURITY_TEST_REPORT.md#post-review-authority-custody-and-contractor-preflight)

## Review the ab56d636 successor evidence

The exact `ab56d636fbf8caeb945b4da75d2ed7fa500153b2975e7f6c641dda57947a7354` archives authenticated under policy 11 and transfer SHA-256 `caa0c1e8a89ffa654cde2587e6511a8965bd156dc221806cc226a55f56bee4f9`. The original Linux ordinary smoke passed in 332.77 seconds. Its original protected-format run denied a changed host observation, and a separate recovery passed in 0.81 seconds after reauthenticating the exact same archive and receipt. The second Linux ordinary attempt stopped in the cancellation fixture and remains recorded. The single Mac run passed both scopes in 1,003.39 and 6.18 seconds. [Run and recovery evidence](SECURITY_TEST_REPORT.md#protected-network-observation)

| Host | Synthetic archive SHA-256 | Protected-format archive SHA-256 |
| --- | --- | --- |
| Linux x86-64 | `892fc1b35dc7d5a99743267b9312c22b59b76ac8865fb9660f9ed5b2c994d47e` | `56c70b588501059066bb7d9f2c3d122c5f32cc494493035e4938608705daf324` |
| Apple-silicon macOS | `31335dcd47f231594766aa67ea1b01fc295984e5e6fc45799f8c5cddcf52da4e` | `cd687c43e2de797777f9e192a66e4c83737d8effecfa49df179e0da81dbd2a35` |

From `target/area51-final-ab56d636-composite`, run `sha256sum -c review-evidence.sha256`. Its SHA-256 is `e16813869bc4be4c272c35f1ede2e4a5ce5cd31682f7ff1c31d88a7c2b6fda2d`. The 107 paths include both original Linux failures, the protected recovery, the Mac qualifier and all four archives. Check `outcomes.tsv`, both package-verifier logs and the named fixture observations in `composite-evidence-index.json`. The reviewer must obtain trust pins independently of the runner. This evidence retains a separate Linux recovery and does not confer operational protected approval.

## Index the final installed evidence

Use the same frozen fingerprint for both runs of `bash ops/qualify-synthetic.sh <source> <evidence-directory> --with-protected-rehearsal`. Keep the two evidence directories separate. Use trusted external key and receipt pins with both archive pair verifiers, and retain their command lines and outputs. Then index the observed evidence for review.

```sh
python3 ops/review-mvp-evidence.py "$reviewed_source" "$linux_evidence" "$macos_evidence" > "$review_index"
```

The index records the archive digests declared in the evidence, hashes of reviewed files, and exact `file:line` locations for fixture observations. Missing checks still appear in the JSON, and the command exits nonzero. Review the raw logs beside the index. The log hashes require separate custody for integrity after collection. The signatures on the two archive families authenticate the signed package and handoff material. Claim scope and pass status for the raw logs require independent review.

| Criteria | Command and artifacts to retain |
| --- | --- |
| MVP-01, MVP-02 | Both qualification commands, `commands.log`, `host`, `rust-version.log`, `final-phase`, `exit-status`, archive and installation logs, each signed Native, Codex and Assembly record, and both paired verifier outputs. |
| MVP-03, MVP-04 | `tests.log` for named property and focused tests, `smoke.log` for acknowledged capsule and exact outcome, and protected rehearsal phase logs for receipt pin, downgrade rejection, declaration-purpose denial, and exact synthetic lifecycle. |
| MVP-05 | Separately approved live Linux account and Contractor acceptance record, exact workflow and policy reviewed, and outcome. Use a separate record for any still-unverified managed workspace policy. Keep credentials and live account records outside the two synthetic evidence directories. |
| MVP-06 | Each `smoke.log` for the same three-component workflow and console Assembly outcome, plus signed archives and paired verification for matching source. |
| MVP-07 | `smoke.log` Director, ledger and recovery observations, authenticated checkpoint and Archive outcomes, and the reviewed protected retention and recovery record. |
| MVP-08 | Per-host 25 fixture observations, property test results, failures/skips, separate `linux-rss-fallback.log` for the Linux opt-in check, remaining coverage from the directive matrix, and independent reviewer decision bound to the exact package digests. |

The retained `13dbe140` baseline in `target/protected-admission-batch-linux-evidence` and `target/parallel-hardware-pair-protected-admission-batch/macos` locates all 25 fixture categories and five property tests per host. It predates the installed protected rehearsal format and is incomplete under this final evidence index. The historical pair verification is retained under `target/parallel-hardware-pair-protected-admission-batch/verify.log`.

One located marker per mandatory category indexes the known installed fixture. Check the directive matrix for narrower fixture scope and remaining checks. The protected rehearsal is synthetic and has separate qualification requirements. [Mandatory adversarial matrix](SECURITY_TEST_REPORT.md#mandatory-adversarial-verification-coverage)

## Rehearse separate backup custody

Use the synthetic snapshot procedure to retain an encrypted copy. Store its recovery key separately from the ciphertext, and give the recovery reviewer the expected ciphertext digest and trusted reviewer public key through independent custody. Use a fresh private directory to rehearse exact read-only recovery. Verify one approved artifact and one approved knowledge revision, then check that a different valid backup fails under the selected digest. Record the test outcome and digests without preserving recovered private contents in the deployment evidence. [Snapshot sealing and review](OPERATOR_RUNBOOK.md#keep-an-encrypted-signed-snapshot-backup)

Before protected operation, document who controls each copy and key, which retention periods apply, and where snapshots, crash dumps, swap, and offline copies may persist. Confirm an independently verified backup before retiring a previous copy. The current rehearsal covers the ciphertext and its inert export. The source snapshot and recovered files remain plaintext, and protected restore and retention qualification are open. [Test evidence](SECURITY_TEST_REPORT.md#encrypted-synthetic-snapshot-custody)

For the operational rehearsal record, fill in the following using role identifiers and evidence digests only. Do not place credentials, keys, or restored data in the record.

| Record | Evidence to retain |
| --- | --- |
| Restore boundary | Approved host, filesystem and independent restore environment. Identify the Director image and publisher-reviewed build by digest. The export is read-only evidence, not replacement live state. |
| Role separation | Identify who captures, who independently reviews, who holds the ciphertext and who holds the recovery key. Record which controls prevent a single restore or rollback from replacing both the Director state and the trusted reviewer decision. |
| Recoverability | Select a generation by its expected ciphertext digest and reviewer public-key fingerprint through the agreed channel. Verify the exact authorized artifact and knowledge revision. Record hashes, expected denials for wrong generation, key and reviewer, and a successful retry with the correct selections. |
| Retention and cleanup | Record both retained generations, the retention decision and date, and which copy is authorized for retirement only after verified successor recovery. Account for temporary plaintext, swap, crash dumps and snapshots without treating deletion as proof of erasure. |
| Activation decision | Record the reviewer and outcome separately. A successful recovery does not authorize a production state import, account use, or protected commissioning. |

## Operator decisions for the final qualification runs

| Decision | Supply through the agreed private review channel | What AREA51 can then verify |
| --- | --- | --- |
| Managed workspace | The approved workspace, member selection, eligible model, confirmation that the administrator allows plan use, and the reviewed request and token limits. The staged test uses Linux, two or three Native requests for Assignment 106 and one Codex request for Assignment 107. | Official enrollment, exact recipient review, both fixed artifacts, recorded usage, and scoped credential lifecycle. [Account test](AUTHENTICATION.md#managed-workspace-qualification-evidence) |
| Claude Enterprise Contractor alternative | Have the employer confirm the exact Enterprise sign-in route, approved organization and user policy scope for a disposable Linux guest. Supply an authenticated reference for the intended settings, not account credentials or a copy of the host profile. | The separate attended sign-in would verify organization, a fresh fetch and effective permissions through the supported CLI. The current diagnostics do not identify the exact applied policy for automated protected admission. The offline checks do not replace this evidence or a Native managed-account path. [Claude route](AUTHENTICATION.md#claude-code-managed-contractor-route) |
| Independent release review | The reviewer verifies the exact frozen source, all four archive digests, and the observed scope against independently selected public trust pins, then records and signs their own decision. | Bind the verdict to the synthetic hardware and release evidence. This is not protected deployment approval. [Reviewer procedure](docs/verification/current-release/README.md) |
| Backup custody | The capture and review identities, the separate ciphertext and recovery-key custodians, and the retention and recovery locations. | Run the custody rehearsal with the intended identities and access boundaries, verify restoration of the selected synthetic records, and record predecessor retention. [Custody rehearsal](#rehearse-separate-backup-custody) |
| Protected deployment after release review | The deployment owner designates the approved host and service identity, the independent authority custodian and current policy. The Director explicitly authorizes activation only after the operational checks pass. | Generate and verify deployment evidence on the actual host. Use an approved maintenance window or a separate lab machine for disruptive tests. Keep the work Mac synthetic. [Deployment verification](#verify-a-reviewed-native-deployment) |

The Director enters account credentials only in the official provider flow. Keep private signing keys and recovery keys with the assigned custodians. The work Mac stays on synthetic inference for this handoff.

The exact `0ebd3bff` Linux package has already staged both synthetic Assignments and passed the consent and missing-profile controls, with no credentials or provider traffic. Do not repeat browser sign-in merely to check readiness. Before preparing live previews, obtain confirmation for the exact registration, workspace, seat, model and existing usage allowance. The private staged state may be recreated from the retained fixture if its temporary directory has expired. [Exact successor offline preparation](SECURITY_TEST_REPORT.md#matched-successor-pair-verified)

The exact signed Linux release also passed the Claude synthetic credential-separation and policy rehearsal and the signed-out loopback checks with the unmodified CLI. It did not demonstrate an employer policy or process an actual account. The Linux-only fixture is unavailable on Mac. That does not affect the previously verified paired native and Codex synthetic workflows. [Claude fixture and remaining limits](SECURITY_TEST_REPORT.md#successor-claude-contractor-boundary-rehearsals)

## Record synthetic qualification before handoff

Use the same reviewed source on Linux x86-64 and Apple silicon. Build and verify the installed package with the compiler and Contractor fixtures enabled. Retain source and package hashes, host versions, durable exit codes, and exact per-profile evidence. Investigate failures and record unavailable checks alongside verified results. [Installed procedure](INSTALLATION.md#install-the-synthetic-package) · [Mandatory coverage](SECURITY_TEST_REPORT.md#mandatory-adversarial-verification-coverage)

Freeze the final reviewed inventory once. Transfer the archive and the reviewed `ops/qualify-pair.sh` helper to the approved AREA51 checkout on the Mac. Record the source and transfer digests through the review channel. Each host runs its copy with the same two pins.

```sh
bash ops/qualify-pair.sh freeze "$reviewed_source" "$new_freeze"
bash "$reviewed_qualification_helper" run "$reviewed_source" "$reviewed_transfer" \
  "$local_source_archive" "$new_host_run"
```

Run the second command once per host with the reviewed helper. Reserve the hardware for that run. An optional fifth argument after `run` points to an existing owned AREA51 build target directory when reusing a qualified local cache. A shared cache requires exclusive use for the run and an already available toolchain. The helper checks the archive digest before extraction and the extracted source digest before building. It invokes `qualify-synthetic.sh --with-protected-rehearsal` on the local host and records `final-phase`, `exit-status` and `qualification.log` in the run directory. The nested `evidence/` directory retains the runner's separate phase, exit status, logs and archive families. Preserve a failed run and use a fresh directory for a retry.

Collect each run's `source-sha256`, `transfer-sha256`, `final-phase`, `exit-status`, `qualification.log` and `evidence/` on the coordinator. The staged source tree and build cache stay on the original host. Supply a separate directory containing the independently reviewed pins. For each of the prefixes `linux` and `macos`, it contains `PREFIX-publisher.pub`, `PREFIX-reviewer.pub`, `PREFIX-protected-publisher.pub` and `PREFIX-protected-release-sha256`. Copy keys and protected receipt pins through the review channel.

```sh
bash ops/qualify-pair.sh verify "$reviewed_source" "$trusted_area51" \
  "$linux_run" "$macos_run" "$review_pins" "$new_pair_record"
```

The verifier records the outcomes for both hosts even if one failed, authenticates the synthetic pair and protected pair separately, and writes a durable exit status. The signatures authenticate package and handoff records. Index the retained per-host fixture logs with `python3 ops/review-mvp-evidence.py "$reviewed_source" "$linux_run/evidence" "$macos_run/evidence"`. Review its observations and any missing evidence against the eight MVP criteria.

If both qualification runs used `--with-protected-rehearsal`, verify the retained protected archives together from either supported host. Supply the reviewed source and both exact publisher receipt digests. Obtain the expected public keys and digests through the review channel and point the command at each runner's `protected/` directory.

```sh
area51 package verify-protected-pair "$reviewed_source" \
  "$linux_evidence/protected" "$linux_publisher" "$linux_reviewed_release" \
  "$macos_evidence/protected" "$macos_publisher" "$macos_reviewed_release"
```

This checks the two archives, their publisher signatures, receipt pins, platform order and shared source. Review each runner's `final-phase`, `exit-status` and `protected-native.log` separately for installed execution evidence. The rehearsal keys authorize the synthetic package checks only. A protected deployment still requires independent review and current conformance.

```sh
area51 doctor
area51 poc confinement-capabilities
for profile in native codex assembly; do
    area51 conformance record "$state" "$profile"
    area51 conformance status "$state" "$profile"
    if area51 admission "$state" "$profile"; then exit 1; fi
done
```

The status for each current fixture should report `synthetic only`. Record the corresponding admission denial and verify that managed guests actually boot. Linux requires access to KVM API 12 and the managed Landlock and seccomp prerequisites. Apple silicon requires the signed ARM64 helper with the exact App Sandbox and Hypervisor entitlements. The Apple wall timer and measured host CPU consumption provide different evidence. [Host qualification](PLATFORM_SUPPORT.md)

Schedule physical sleep or wake, reboot, network changes and disruptive pressure on an approved maintenance window or disposable equivalent host. Current synthetic clock and interruption tests do not establish every physical transition. Test managed accounts only in a separately approved workspace and continue using synthetic fixtures on the work Mac. Production activation requires independent review, dedicated identities, private state and backup custody, explicit Director approval and verified removal of obsolete access. [Managed account qualification](AUTHENTICATION.md)
