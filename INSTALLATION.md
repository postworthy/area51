# Build, install, and verify AREA51

## From a source checkout

```sh
./build.sh --setup
```

This builds a synthetic package, installs it into a digest-named user-owned
directory under `target/area51-source-installations/`, and runs the installed
managed preflight. It prints the initialization and launch commands and does
not write to an existing Director store. If hardware or host policy fails the
preflight, the script reports the failure and leaves the CLI available.

The script reuses available tools. It can bootstrap pinned Rustup locally.
If host packages are missing, it prints the exact APT command on a supported
Debian-family build host, or the Homebrew command when Homebrew is already
available on Apple silicon. It asks before running either. For noninteractive
builds, `--install-deps` explicitly authorizes that system package operation.
Install Xcode Command Line Tools separately when Apple Clang is unavailable.
The script does not install Homebrew, change KVM permissions, or disable host
security controls.

## Build and install a Debian release package

On a Linux x86-64 build host with `dpkg-deb` and `readelf` available:

```sh
./build.sh --deb
bash ops/smoke-deb.sh target/packages/area51_0.1.0_amd64.deb
```

The build emits the `.deb` and its SHA-256 file in `target/packages/`.
Attach the reviewed artifacts to a release. Install the downloaded package
with `sudo apt install ./area51_0.1.0_amd64.deb`, then run `area51 init`
and `area51` as your ordinary user. Verify the artifact through a trusted
release channel before installing it. A local `.deb` is not authenticated
by APT repository signatures. The package requires the glibc version
recorded in its metadata, which reflects the build host and linked runtime.
Do not assume that a build for a newer distribution runs on an older one.

The package installs a launcher and manual at the standard locations and
keeps the inventory-verified runtime archive under `/usr/share/area51`.
The launcher installs its pinned bytes offline into a version-specific,
owner-only directory on first use. No maintainer scripts run at system
install time. Removing the Debian package does not delete user-owned
runtime caches or Director data. Remove a retired runtime cache directory
only after its workers have stopped. OCI tools are suggestions, not base
dependencies. Protected deployment remains disabled.

The smoke extracts the real Debian package without administrator privileges.
Use `--with-kvm` to add managed preflight and a real synthetic guest run on
a qualified host. It does not install the package into the system or access
any model account.

## Build a development bundle only

From the checkout, run:

```sh
./build.sh
```

The script uses Rustup to provision Rust 1.96.0 and the Linux guest target. It builds AREA51, verifies the pinned libkrun source commit and firmware archive digest, and runs a runtime preflight. The result is in `target/area51-bundle/`, with the executable and worker alongside the `runtime/` directory.

On Linux x86-64, have Git, curl, Clang, the system linker and static C development files available. The script prefers `clang-18` when present and accepts `CC_LINUX` to select another compiler. On Apple silicon, have Git, curl, Xcode Command Line Tools, LLD and XZ available. The script applies the developer Hypervisor entitlement on macOS. The build and synthetic smoke test were verified on an Apple M4 Max. [Test evidence](SECURITY_TEST_REPORT.md)

The script first uses Rustup on `PATH`, then looks for an existing checkout-local Mac installation under `target/macos-tools/`. On a clean checkout without either, it verifies the official Rustup 1.29.3 launcher against the pinned host SHA-256 and creates private Cargo and Rustup homes under `target/area51-rustup-1.29.3-<host>/`. The bootstrap leaves shell profiles alone. Both the build and qualification scripts can reuse the private installation. The build also adds the standard Apple-silicon Homebrew bin directory for SSH shells.

To run the synthetic VM experiment after building, use the command printed by the script or run:

```sh
target/area51-bundle/area51 poc run target/area51-bundle/runtime target/area51-bundle/area51-worker
```

To retain this synthetic run's disclosure ledger, preview and approve the assignments in a private directory before launching the workers:

```sh
ledger_dir=$(mktemp -d)
target/area51-bundle/area51 poc preview > "$ledger_dir/review.txt"
cat "$ledger_dir/review.txt"
target/area51-bundle/area51 poc approve "$ledger_dir" "$ledger_dir/review.txt"
target/area51-bundle/area51 poc organization "$ledger_dir"
target/area51-bundle/area51 poc release-preview > "$ledger_dir/release.txt"
cat "$ledger_dir/release.txt"
target/area51-bundle/area51 poc release-approve "$ledger_dir" "$ledger_dir/release.txt"
target/area51-bundle/area51 poc run target/area51-bundle/runtime target/area51-bundle/area51-worker --ledger "$ledger_dir"
target/area51-bundle/area51 poc disclosures "$ledger_dir"
target/area51-bundle/area51 poc artifacts "$ledger_dir"
target/area51-bundle/area51 poc releases "$ledger_dir"
target/area51-bundle/area51 poc archive "$ledger_dir"
target/area51-bundle/area51 poc archive-disclosures "$ledger_dir"
```

Run the approval command after reviewing the preview. Launch with `--ledger` requires the exact stored approvals before any worker starts. The standalone smoke without `--ledger` uses built-in fixture approvals and temporary state. The read-only disclosure command distinguishes acknowledged capsules from unconfirmed attempts.

Review the Clearance before approving it. Its approval lasts ten minutes, with a single send attempt per requesting execution. The Invert lineage can receive information from up to two distinct Cells, including its own, across all retries and replacements. The artifact command verifies each SHA-256 digest before listing the producing execution, file revision, size and Cell restrictions. To migrate a version 1 through 14 synthetic ledger, review the current preview with its Program, Cells, Commission, Archive grants and exposure limit and rerun `poc approve` against that directory. The migration conservatively applies all known Cells in a Program to legacy outputs that lacked restriction snapshots. Historical artifacts without placement remain available for Director inspection and cannot be staged. Review and approve a new assembly manifest if the previous review predates the artifact restriction fields. Use `poc archive-disclosures` to inspect exact Archive responses and their acknowledgements.

Use `poc archive` to find the proposal ID. For a fresh fixture run, review and accept proposal 1 with these commands.

```sh
bundle=target/area51-bundle
"$bundle/area51" poc archive-review "$ledger_dir" 1 > "$ledger_dir/proposal.txt"
cat "$ledger_dir/proposal.txt"
"$bundle/area51" poc archive-accept "$ledger_dir" 1 "$ledger_dir/proposal.txt"
```

The review shows the proposed Markdown, the producing artifact digest and every applicable Cell restriction. Acceptance requires the exact reviewed file and the page's current revision as the proposal base. Accepted revisions keep their restrictions.

To review and stage selected artifacts, choose their execution IDs from `poc artifacts`. For a fresh fixture run, executions 1 through 3 produce the three integration components, execution 4 produces an independent Commission reference, and execution 5 exercises cancellation.

```sh
bundle=target/area51-bundle
"$bundle/area51" poc assembly-preview "$ledger_dir" 1 2 3 > "$ledger_dir/assembly.txt"
cat "$ledger_dir/assembly.txt"
"$bundle/area51" poc assembly-approve "$ledger_dir" "$ledger_dir/assembly.txt" 1 2 3
"$bundle/area51" poc assembly-stage "$ledger_dir" "$bundle/runtime" "$bundle/area51-worker" 1 2 3
"$bundle/area51" poc assemblies "$ledger_dir"
```

Review the manifest before approving it. The stage command requires the same ordered selection and verifies its readback in a fresh guest. Run `bash ops/smoke-assembly.sh` from a built checkout to exercise the synthetic fixture and its approval denials with temporary state.

To provision the offline Rust compiler for the synthetic Assembly Facility, build and run the extended smoke:

```sh
./build.sh --assembly-compiler
bash ops/smoke-assembly.sh --compile
```

The build fetches and verifies the Linux musl compiler and standard library for the guest architecture. The smoke requests a separate manifest approval for compiling the three exact inputs. The integration guest compiles and runs the fixture without network access.

To include the synthetic Codex contractor in that same smoke, provision both optional payloads:

```sh
./build.sh --assembly-compiler --codex-contractor
bash ops/smoke-assembly.sh --with-contractor
```

The extended smoke runs the all-native assembly first. It then keeps the Invert and Severity artifacts and selects a separately approved Codex Clamp artifact with its own revision and digest. The mixed manifest requires a new approval. A separate assembly guest compiles and tests the selected bytes.

## Install the synthetic package

To build and run the complete installed synthetic qualification on a supported host, use the reviewed source fingerprint and a new private evidence directory.

```sh
bash ops/qualify-synthetic.sh "$reviewed_source_sha256" "$evidence_dir"
```

The qualifier checks its disposable copy of the reviewed source before building. To run that same check by itself without a build, installation or guest launch, use `bash ops/smoke-package.sh --source-check-only "$reviewed_source_sha256"`.

Use the same reviewed fingerprint on both hosts. The runner copies the archive and its release metadata into the private evidence directory and checks the copy before using it for the smoke. Budget about 425 MB for the retained archive per run. The runner also saves the host and Rust versions, exact commands, release test and smoke output, and the archive SHA-256. After uninstall, it verifies the retained archive, signatures and handoff records together. A successful run records `complete` in `final-phase` and `0` in `exit-status`, with the signed synthetic handoff and its supporting files under `handoff/`. A failed run preserves its final phase, logs and exit status. Retain the expected signer fingerprints in your review record. The installed smoke creates temporary synthetic identities and signing keys. [Offline handoff verification](BOOTSTRAP_HANDOFF.md#verify-retained-synthetic-evidence)

To also rehearse the protected Native lifecycle, append `--with-protected-rehearsal`. This retains a second archive under `protected/` and exercises it with a disposable publisher, private state and a fixed loopback provider. Allow space for both retained archives and the temporary installation. The rehearsal has no account or mission data and issues no deployment activation.

Build a platform-specific offline archive containing both optional payloads:

```sh
./build.sh --assembly-compiler --codex-contractor --package
```

The archive, checksum and unsigned `.release` metadata are in `target/packages/`. New packages include host-only third-party license texts and source references under `notices/`. Apple-silicon packages also include the locked Debian sysroot inputs and the static Linux init provenance in `notices/libkrun-1.19.8/`. Keep the source fingerprint and archive SHA-256 from the reviewed build in a trusted record. The fingerprint covers the standalone inference and Contractor smokes as well as the installed qualification scripts. For synthetic publisher testing, create a fresh signing key in a private directory. Sign only metadata from the reviewed build. [Package notices and release provenance](DEPENDENCIES.md#synthetic-package-notices)

```sh
verifier=target/area51-bundle/area51
"$verifier" package keygen-synthetic "$private_key" "$public_key"
"$verifier" package sign-synthetic "$private_key" "$archive.release" "$signature"
```

Obtain the installer, an already trusted native AREA51 verifier and the publisher public key independently of the archive. Use the verifier's absolute path. Create a user-owned parent directory and choose an unused installation prefix within it.

For a fresh prefix, use signed initial release metadata with no predecessor. The archived handoff from an installed smoke can record a later signed release after the upgrade checks even when the archive bytes match. Verify that handoff for review, and use a publisher-signed initial release receipt for a new installation. The installer rejects a successor receipt unless its exact predecessor is already installed.

```sh
bash ops/package-synthetic.sh install-signed "$archive" "$prefix" "$trusted_verifier" \
  "$trusted_public_key" "$archive.release" "$signature" "$source_sha"
"$prefix/area51" doctor
"$prefix/area51" init "$state_dir"
"$prefix/area51" director status "$state_dir"
bash "$prefix/ops/smoke-assembly.sh" --with-contractor "$prefix"
bash ops/package-synthetic.sh verify "$prefix" "$source_sha"
bash ops/package-synthetic.sh uninstall "$prefix" "$source_sha"
```

The verifier authenticates the release metadata and checks the platform, reviewed source fingerprint and copied archive digest before extraction. The installer checks the signed inventory digest against the extracted manifest in private staging, verifies the entire payload and checks local executable signatures on macOS before publishing the prefix. The explicit digest-only command `bash ops/package-synthetic.sh install "$archive" "$prefix" "$archive_sha" "$source_sha"` remains available for historical synthetic archives. [Ed25519 specification](https://www.rfc-editor.org/rfc/rfc8032)

New packages write version 2 of the inventory. Package verification and uninstall also support historical version 1 inventories using their original source fingerprint. The managed worker command requires version 2. Keep ledgers and account state outside the installation prefix. Uninstall verifies and removes the managed prefix and leaves separate state in place. Production publisher key provisioning, macOS notarization and protected operation remain pending. [Apple code signature verification](https://developer.apple.com/documentation/technotes/tn3161-inside-code-signing-certificates) · [Apple distribution signing](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac/)

On the signed `04aa4ec2` candidate, identify the install through its reviewed source fingerprint and signed publisher receipt, not `area51 --version`, which that candidate does not implement. Use the exact installed path in commands. The `verify` command above checks the supplied reviewed source against the installed inventory without creating Director state or booting a guest.

Run `"$prefix/area51" doctor --managed` to check the installed Native profile and its host prerequisites. Select an optional installed profile with `doctor --managed codex` or `doctor --managed assembly`. Managed preflight checks the package inventory and profile payload, including the signed helper on macOS, and tests required host capabilities. VM boot, profile conformance, and protected admission still have separate checks.

### Bring a Codex binary to a base synthetic installation

The base synthetic package can import the pinned official Codex 0.173.0 Linux musl executable instead of bundling it with `--codex-contractor`. Supply the extracted executable, not the archive or an npm launcher. A Linux host installation can be reused if its underlying executable matches the pin. On Apple silicon, supply the Linux AArch64 executable, not the macOS executable. [Official pinned Codex release](https://github.com/openai/codex/releases/tag/rust-v0.173.0)

```bash
"$prefix/area51" contractor import /path/to/codex-linux-musl
"$prefix/area51" doctor --managed codex
```

The import stores a private read-only copy next to the installation. The package and signed macOS helper remain unchanged. The helper receives only that opened file, verifies the executable hash again, and stages it read-only inside the guest. A package that contains Codex keeps using its reviewed payload. An invalid or missing packaged payload does not fall back to the import. This does not enroll an account, reuse a host login, or enable protected Contractor operation.

### Bring Claude Code to a base synthetic installation

Supply the pinned official Claude Code 2.1.332 Linux musl executable and the matching Alpine musl 1.2.5-r24 loader. The Linux guest architecture is x86-64 on the initial Linux host and AArch64 on Apple silicon. Use the extracted loader (`lib/ld-musl-x86_64.so.1` or `lib/ld-musl-aarch64.so.1`), not the package archive. Both files must match the built-in size and SHA-256 pins. A macOS CLI, a launcher script, and a different release are not accepted. [Claude release integrity](https://code.claude.com/docs/en/setup#binary-integrity-and-code-signing)

```bash
"$prefix/area51" contractor import claude /path/to/claude-linux-musl /path/to/ld-musl.so.1
"$prefix/area51" doctor --managed claude
"$prefix/area51" contractor smoke claude
```

Import publishes the private pair together outside the installed package. The managed helper gets only the two read-only descriptors and verifies them again before staging. The smoke creates temporary synthetic state, starts a fresh guest, checks the exact CLI version, confirms signed-out startup and tool denials, and tears down. Its requests only reach the synthetic guest loopback fixture. Runtime preflight does not enable accounts. Live login, real assignments, and protected Claude operation are unavailable.

### Upgrade a signed synthetic installation

Keep the exact signed release metadata with each reviewed build. A signed install writes its metadata and signature into the prefix as a publisher receipt. The publisher can issue the next release by supplying the archived predecessor metadata and a higher release sequence. Use `-` in place of `"$previous_release"` when issuing an initial numbered release.

```sh
"$verifier" package sequence-synthetic "$new_archive.release" "$new_sequence" \
  "$previous_release" "$new_release"
"$verifier" package sign-synthetic "$private_key" "$new_release" "$new_signature"
```

After outstanding work exits, run the upgrade from the reviewed installer with the same independently trusted verifier and publisher key. Supply the reviewed fingerprints of both builds.

```sh
bash ops/package-synthetic.sh upgrade-signed "$new_archive" "$prefix" "$trusted_verifier" \
  "$trusted_public_key" "$new_release" "$new_signature" "$new_source_sha" "$active_source_sha"
"$prefix/area51" doctor
```

Activation requires an atomic directory exchange on the local filesystem. The installer rechecks the active signed receipt under a lock before exchanging the directories, and a successful upgrade carries its own receipt. A failed update before exchange leaves the active release intact. An interrupted process can leave private `.area51-install.*` staging in the install parent. Check which release is active and confirm that the installer has exited before removing its abandoned staging. If the binary payload changes, collect fresh conformance evidence for the upgraded deployment. State lives separately from the install prefix.

The signed updater and managed workers coordinate through advisory locks in the owner-controlled installation parent. AREA51 creates an empty private `.area51-generation.lock` there. The trusted helper holds a read-only lease on that file until it exits, including when the Director supervisor terminates abruptly. An updater waits while a managed helper holds the lease. Leave the marker in place for as long as that parent can contain an AREA51 installation.

Use these controls on a local filesystem. Stop all managed executions before using the shell uninstall workflow or modifying a prefix directly. These operations bypass the signed updater's writer locks. Keep the state directory separate when removing a prefix.

Upgrade requires the signed receipt written at installation. For a historical installation without a receipt, use a new signed install at a fresh prefix and retain the separate state. Sequence checks use the receipt in the active prefix. Restoring the entire prefix from a backup requires separate release review. The synthetic updater covers local process interruption. Power-loss durability, update download and trust-root rotation need separate qualification. [Linux atomic rename](https://www.man7.org/linux/man-pages/man2/renameat2.2.html) · [Apple volume swap support](https://developer.apple.com/documentation/foundation/urlresourcevalues/volumesupportsswaprenaming?changes=__1_2)

On Linux the installed compiler is under `runtime/compiler-1.96.0`. On macOS the package stores it once in the signed VMM helper's `Contents/Resources` directory. Director Assembly verifies the payload at its installed location and binds the exact guest overlay to its review.

Choose `state_dir` outside the install and build checkout, under an existing trusted parent. `area51 init` defaults to `$HOME/.area51`. It creates an owner-only directory and records a synthetic Director identity for the current effective OS user. Run `area51 director status` with the same directory to read that identity. Reinitialization returns the original identity. Restore procedures that change the filesystem directory identity will require explicit recovery. The record fingerprint checks consistency. The OS account, host permissions and trusted application remain the authentication boundary.

From an interactive terminal, open the initialized Director console with `"$prefix/area51" director console "$state_dir"`. With default initialized state, `area51` opens it directly. The repository's full hardware smoke uses Python 3's standard library to drive a pseudoterminal. Building, installing and using the executable do not require Python.

From a verified installed prefix, run `"$prefix/area51" conformance record "$state_dir"` to exercise the native runtime, crash recovery and credential isolation in fresh synthetic state. Linux uses `dbus-daemon` and `gnome-keyring-daemon` for the private credential fixture. macOS uses an explicit temporary file-based Keychain.

Select `codex` or `assembly` as the final argument to record those optional installed profiles. Their probes run the confined guests against synthetic artifacts. Each profile writes a separate schema 3 record under the Director's private state. The record binds the verified installation, selected payload, host OS, boot session, confinement profile and policy. Earlier records need to be regenerated. Run `area51 conformance status "$state_dir" [profile]` to inspect current synthetic evidence. Evidence expires after 24 hours. `area51 admission "$state_dir" [profile]` still denies protected operation for every synthetic profile.

To run the native synthetic fixture with recoverable scratch and host confinement, use `"$prefix/area51" poc managed-run "$state_dir" "$prefix/runtime" "$prefix/area51-worker"`. The managed command verifies the installed native files against the package manifest. On macOS it checks the packaged App Sandbox helper's local code signature. On Linux the helper applies Landlock and seccomp before boot. The check uses IPv4 and IPv6 loopback listeners and requires permission denials from the helper. Scratch lives under `worker-runs/` inside the initialized state directory. Use a short local state path so the worker sockets fit the host Unix socket address limit. After an interrupted run, `"$prefix/area51" recover "$state_dir"` removes only registered scratch with a released operating-system lease. It reports active and unrecognized entries for the Director. This command accepts the installed synthetic profile only.

Run `"$prefix/area51" poc confinement-capabilities` to check availability and `"$prefix/area51" poc confinement "$prefix/runtime" "$prefix/area51-worker"` to exercise the separate host VMM policy probe. Linux requires Landlock ABI 6 or newer for abstract Unix scope. Managed Linux workers use an inherited descriptor and refuse host socket creation. The separate macOS probe uses the deprecated `sandbox-exec` diagnostic. Managed macOS workers use App Sandbox, and protected operation remains disabled. [Linux Landlock](https://docs.kernel.org/userspace-api/landlock.html) · [Apple App Sandbox](https://developer.apple.com/documentation/security/app-sandbox)

The same smoke also captures and restores a bounded native checkpoint. For manual verification, run `poc checkpoint-capture <private-directory> <bundle-directory> <worker>` against the approved synthetic ledger. Use the printed checkpoint ID with `poc checkpoint-preview` and save the exact reviewed output. Run `poc checkpoint-approve <private-directory> <checkpoint-id> <reviewed-file>`, then `poc checkpoint-resume <private-directory> <bundle-directory> <worker> <checkpoint-id>`. Inspect the persisted result with `poc checkpoints <private-directory>`.

Run `target/area51-bundle/area51 poc responses target/area51-bundle/runtime target/area51-bundle/area51-worker` to verify the native Responses transport separately. This command starts its own synthetic loopback server and two microVMs. It requires no provider account or credential.

Run `target/area51-bundle/area51 poc signin` to exercise the synthetic sign-in callback and HTTPS code exchange. It uses local loopback and an ephemeral TLS certificate. It can run without virtualization, internet access or a provider account.

Run `target/area51-bundle/area51 poc oidc-discovery` to check direct HTTPS access to the public OpenAI identity metadata and signing-key set. This separate check needs internet access and uses no account or credential. The shared synthetic smoke can run without it.

Run `target/area51-bundle/area51 poc credential-store` to test synthetic credentials in a temporary native store. On Linux this development probe needs `dbus-daemon` and `gnome-keyring-daemon`. It starts its own bus and keyring. On macOS it creates a private temporary Keychain. The shared assembly smoke runs independently of desktop credential-service availability.

Run `target/area51-bundle/area51 poc enrollment` to test first registration, safe replacement and mismatched accounts with the same isolated stores. The live `auth enroll` and `auth reauthorize` commands use the Director's ordinary native store and should be used only for an explicitly approved account test. [Authentication workflow](AUTHENTICATION.md)

Run `target/area51-bundle/area51 poc refresh` to exercise expiry, rotated tokens and interrupted refresh recovery with the synthetic HTTPS endpoint and isolated native stores. `auth status` reads local account state. `auth refresh` contacts OpenAI for the explicitly selected profile. [Authentication workflow](AUTHENTICATION.md)

Run `target/area51-bundle/area51 poc signout` to test local credential removal and remote revocation outcomes against a synthetic issuer. `auth signout` contacts OpenAI for the selected live profile unless the Director passes `--local-only`. [Authentication workflow](AUTHENTICATION.md)

Run `target/area51-bundle/area51 poc subscription target/area51-bundle/runtime target/area51-bundle/area51-worker` to test authenticated Responses over HTTPS with actual isolated workers. This separate probe needs hardware virtualization and the same Linux native-store fixture tools as `poc credential-store`. It makes no live inference requests. [Authentication workflow](AUTHENTICATION.md)

Run `bash ops/smoke-inference.sh` to verify durable inference approvals and usage across Director processes. The smoke creates a private synthetic ledger, independently reopens it, rejects an altered review and saves the exact review. Use `poc subscription ... --ledger <private-directory>` and then `poc inference-usage <private-directory>` to retain and inspect the synthetic records.

The inference smoke also exercises the live-account dispatch gate against a synthetic HTTPS endpoint. It confirms that missing, mismatched and used approvals cannot load credentials or dispatch. Running this smoke does not use the Director's real account. [Operator procedure](OPERATOR_RUNBOOK.md)

For the separate Codex contractor fixture, build with `./build.sh --codex-contractor` and run `bash ops/smoke-contractor.sh`. Combine the flag with `--assembly-compiler` to provision both optional payloads. The build downloads and verifies the pinned Linux guest executable for the host's architecture. The smoke tests payload and request rejection, a broker-mediated app-server turn against a credential-free host fixture, cancellation during an incomplete stream, and denial of synthetic native subagent calls. It also reviews a synthetic contractor capsule, runs the artifact fixture and reopens the ledger in a separate Director command to verify the successful execution. It requires hardware virtualization. [Contractor authentication status](AUTHENTICATION.md)

## Manual build on Linux x86-64

Install development prerequisites using your normal system policy. The verified build used Clang 18.1.3, the system C linker and static GNU libc development files for upstream init, and Rust's musl target for the worker. The user running the fixture needs access to `/dev/kvm`. The commands below install no system packages.

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --bin area51
cargo build --locked --release --target x86_64-unknown-linux-musl --bin area51-worker

runtime_dir="$(pwd)/runtime"
mkdir -p "$runtime_dir"
git clone --branch v1.19.8 --depth 1 https://github.com/libkrun/libkrun.git "$runtime_dir/source"
test "$(git -C "$runtime_dir/source" rev-parse HEAD)" = c4d283c233bc0ae1993c289ec2a1b4da2242f1f8
(cd "$runtime_dir/source" && CC_LINUX=/usr/bin/clang-18 cargo build --locked --release -p libkrun)
cp "$runtime_dir/source/target/release/libkrun.so" "$runtime_dir/libkrun.so.1.19.8"

curl -fL https://github.com/libkrun/libkrunfw/releases/download/v5.6.2/libkrunfw-x86_64.tgz -o "$runtime_dir/fw.tgz"
(
  cd "$runtime_dir" &&
  printf '%s\n' '016c32ddb2a28aa300382cab33352d63a41a901eb36ee8d1ca24b389791c8b91  fw.tgz' | sha256sum -c -
) &&
tar -xOzf "$runtime_dir/fw.tgz" lib/x86_64-linux-gnu/libkrunfw.so.5.6.2 > "$runtime_dir/libkrunfw.so.5.6.2" &&
ln -s libkrunfw.so.5.6.2 "$runtime_dir/libkrunfw.so.5"

target/release/area51 doctor
target/release/area51 poc runtime "$runtime_dir"
target/release/area51 poc run "$runtime_dir" target/x86_64-unknown-linux-musl/release/area51-worker
```

Run each block only after the previous block succeeds. The firmware archive and digest are from [libkrunfw v5.6.2](https://github.com/libkrun/libkrunfw/releases/tag/v5.6.2). The installed runtime path may be any dedicated local directory without a colon. Review the trusted source before building it.

## Apple-silicon build details

The script cross-compiles the tagged libkrun init for Linux ARM64 using Apple's Clang, LLD and the Debian sysroot prepared by upstream's Makefile. It then passes the resulting static init to the locked build of the libkrun package. The full upstream workspace also builds display and input tooling with a separate libclang loader dependency.

The script compiles the verified `libkrunfw-prebuilt-aarch64.tgz` kernel bundle with the host C compiler, then signs AREA51 with the local development Hypervisor entitlement. The VMM helper runs the same executable. [Tagged libkrun build](https://github.com/libkrun/libkrun/blob/v1.19.8/Makefile) · [Pinned firmware release](https://github.com/libkrun/libkrunfw/releases/tag/v5.6.2) · [Apple Hypervisor entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.hypervisor)

## Protected release preparation

`./build.sh --package-protected` emits the unsigned `area51-protected-<platform>.tar.gz` archive and its sequence-1 `.release` metadata under `target/packages/`. The metadata binds the reviewed source, exact archive and protected inventory. Have the independent publisher sign the exact metadata bytes and supply the public key and reviewed metadata SHA-256 through independent custody.

Use `./build.sh --package-all` to emit both the synthetic and protected archives from the same staged build. Keep each archive with its own `.release` metadata and checksum. Add `--assembly-compiler` and `--codex-contractor` to include those guest payloads in both archives.

```bash
bash ops/package-synthetic.sh install-protected-signed \
  "$archive" "$new_prefix" "$trusted_verifier" "$publisher_public" \
  "$release_metadata" "$signature" "$reviewed_source" "$reviewed_release_sha256"
```

The installer bounds the private archive copy, verifies the publisher signature and reviewed digests before extraction, checks platform signatures where applicable, and installs only into a new prefix. Protected commissioning still requires independently reviewed qualification evidence, Director activation and current authority. [Protected review procedure](BOOTSTRAP_HANDOFF.md#verify-a-reviewed-native-deployment)

For a protected upgrade, have the publisher verify the active installation and prepare successor metadata with `area51 package sequence-protected <build-metadata> <sequence> <active-prefix> <trusted-publisher-public-key> <active-release-sha256> <new-release-metadata>`. Sign the exact successor metadata independently. Use `upgrade-protected-signed` with the installer arguments above and append the independently reviewed active release digest. The installer checks the signed predecessor before extraction and again under the exclusive generation lock, then atomically replaces it. A changed release needs its own protected qualification and activation.
