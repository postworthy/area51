# Platform support

| Host | Candidate guest / backend | Evidence |
| --- | --- | --- |
| Linux x86-64 | Linux x86-64 / KVM | The installed three-Cell synthetic smoke passed on local KVM. Separately approved live native and Codex Contractor tests completed using the fixed synthetic workloads. Protected deployment remains unqualified. |
| Apple silicon | Linux ARM64 / Hypervisor.framework | The installed three-Cell synthetic smoke passed on an Apple M4 Max running macOS 27.2.1. This three-Cell smoke used synthetic accounts and inference. Protected deployment remains unqualified. |
| Linux ARM64 | Linux ARM64 / KVM | Candidate. Hardware verification pending. |
| Intel macOS and Windows, including WSL2 | Deferred | Outside the initial target set. |

The `e31aff5e` package pair passed the full installed synthetic suite and real-guest protected Native rehearsal on both first-class hosts. The pair verifier authenticated both archive families against runner-captured keys. Protected commissioning remains disabled on both first-use installations. [Exact package and review evidence](BOOTSTRAP_HANDOFF.md#independent-mvp-review-checklist)

The Debian OCI clean-room extension has separate Linux x86-64 synthetic
evidence. Its dynamic ELF Research path does not imply Apple-silicon
qualification, x86-64 emulation, or protected deployment on either host.
[OCI qualification and current limits](SECURITY_TEST_REPORT.md#debian-oci-extension)

The shared Hangar path has separate installed Linux x86-64 evidence for
Native in-place tool activation, reviewed cutover and recovery, and a
synthetic clean-room workflow driven through the Director console by a
pinned loopback fixture. The fixture does not qualify arbitrary analyzers.
Installed qualification covers these signed-out synthetic Contractor flows:

| Runtime | Linux x86-64 | Apple silicon | Credentialed OCI or checkpoint/resume |
| --- | --- | --- | --- |
| Codex 0.173.0 | Reviewed read-only OCI mount and same-turn checksum | Reviewed ARM64 OCI mount and same-turn checksum | Unqualified and disabled in shared OCI |
| Claude Code 2.1.332 | Same-turn checksum, including private review and launch through Director chat | Same-turn checksum, including private review and launch through Director chat | Unqualified and disabled in shared OCI |

Both adapters use fixed guest-local model fixtures, not external inference.
The OCI disk does not replace a Contractor's runtime root. The checksum
flow does not qualify general package installation. These results do
not change the separate existing account-integrated Contractor paths.

Separately, Linux x86-64 KVM verified approved hosted Codex checksum and
bounded static tool-result cases. Apple silicon has not passed the
equivalent signed-in Claude cases.
[Hosted Contractor evidence](SECURITY_TEST_REPORT.md#hosted-contractor-tool-result-evidence)

[Apple-silicon evidence](SECURITY_TEST_REPORT.md#shared-hangar-and-dedicated-research-retirement) also covers an
offline ARM64 image materialized in a disposable guest, separately
approved and attached read-only to an ordinary synthetic Native
repository Assignment. The Mac provisioning tools disk is staged
separately. Installed Apple-silicon Native evidence also covers in-place
checksum activation, base cutover and private checkpoint recovery with
a pinned local fixture. It does not qualify live accounts, general
package installation or opaque inputs.
On Linux x86-64, a fixed synthetic x86-64 ELF passed the shared
worker-led radare2/r2ghidra analysis, spec-only release, separate
Implementation, and independent Assembly verification. The Director
console exercised the same workflow with a scripted local model. This
qualifies the pinned ELF main, metadata, and import profiles.
An installed Linux KVM test also used an actual manifest-pinned
offline Gemma 4 31B recipient. Its Native Assignment requested the
reviewed ELF-main profile and produced a Cell-private text spec from
the bounded observation. The installed run denied an altered review
and replay and recorded no hosted inference. After separate Clearance,
a second offline Gemma recipient received only the spec and its
approved brief. Independent Assembly accepted that generated replacement
and rejected a scripted mismatch. This does not qualify arbitrary
local coding or offline model inference for an OCI Assignment on macOS.
The actual local Director also completed the shared synthetic workflow.
After a first build failed the independent check, the corrected isolated
build passed and a deliberate mismatch was rejected. Dedicated Research
provisioning has been retired. Existing historical receipts remain
private and cannot authorize a shared Hangar.
Linux also passed a real offline, same-Cell evidence synthesis using
two reviewed invocation receipts and one text artifact. The review
pinned the exact model prompt and omitted unselected binary streams.
This is not an arbitrary evidence lookup tool or a cross-Cell release.
The installed Linux shared catalog also verified preparation of official
Debian Stable Slim, a byte-exact per-Cell approval, and a Native launch
of the pinned read-only disk. Switching to offline-only policy or
revoking the default manifest blocked that previously approved launch.
Apple silicon continues to use approved offline OCI images, not the
automatic public Stable Slim route.
A separate Linux x86-64 KVM smoke qualified one Director-invoked
dynamic glibc ELF observation in an approved OCI image, including
exact binary I/O, deadline, replay and revoked-image denial. It
creates Director-only evidence without inference or an artifact.
The Linux KVM fixture also prepared a base from an exact local
Debian package and booted a fresh Native Assignment against that
separately approved read-only disk. The scripted worker-triggered
cutover to that class of base also passed, with private checkpoint
recovery when the target was revoked before restore. It does not
qualify packaged Contractors. No private inputs,
arbitrary analyzers or architecture emulation were qualified.
The signed Debian package smoke passed on Linux with both an offline
import and the checked public default as the parent. The latter still
requires the public source policy for launch, and revocation of the
default or signed package policy denies the derivative. Both builders
were isolated and received no network or task inputs. The same source
passed the existing offline ARM64 smoke without enabling this Linux
package path on Apple silicon.
[Shared Hangar evidence](SECURITY_TEST_REPORT.md#shared-hangar-and-dedicated-research-retirement)

Linux probes read/write access to `/dev/kvm` and KVM API version 12. macOS probes `kern.hv_support`, which does not verify that the helper can instantiate a VM. Launching the host helper on macOS requires the Hypervisor entitlement. [Apple Hypervisor documentation](https://developer.apple.com/documentation/hypervisor)

The installed managed native synthetic path uses macOS App Sandbox or Linux Landlock and seccomp. macOS relays the broker through an app-private listener and inherited socketpair. Linux attaches an inherited socketpair directly to a dedicated guest virtio-console port and disables vsock. Both platforms exercise unrelated host Unix socket denials and IPv4 and IPv6 TCP and UDP loopback controls. Both loopback families are required for these checks. The protected deployment qualification remains open. [Managed native confinement evidence](SECURITY_TEST_REPORT.md#linux-managed-inherited-broker)

Both installed hosts used the reviewed wall cutoff to stop a held root and delegated parent and child. Linux enforces an additional hard VMM CPU limit. The Apple-silicon Native pressure test observed that the managed CPU watchdog stopped its VMM independently of the wall alarm at a tightened test limit. The full installed watchdog smoke passed on both hosts. [Wall-time evidence](SECURITY_TEST_REPORT.md#reviewed-assignment-wall-cutoff-and-qualification-evidence) · [Sampled CPU evidence](SECURITY_TEST_REPORT.md#macos-sampled-managed-vmm-cpu-cutoff)

Signed synthetic installation and local upgrade use OS-native directory activation. Upgrade requires atomic directory exchange support on the filesystem containing the prefix. Qualification exercised the local Linux and macOS filesystems used by the shared smoke. [Upgrade evidence](SECURITY_TEST_REPORT.md#authenticated-synthetic-package-upgrade)
