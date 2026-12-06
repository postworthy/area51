# Platform support

| Host | Candidate guest / backend | Evidence |
| --- | --- | --- |
| Linux x86-64 | Linux x86-64 / KVM | The installed three-Cell synthetic smoke passed on local KVM. Separately approved live native and Codex Contractor tests completed using the fixed synthetic workloads. Protected deployment remains unqualified. |
| Apple silicon | Linux ARM64 / Hypervisor.framework | The installed three-Cell synthetic smoke passed on an Apple M4 Max running macOS 27.2.1. All verification on this host used synthetic accounts and inference. Protected deployment remains unqualified. |
| Linux ARM64 | Linux ARM64 / KVM | Candidate. Hardware verification pending. |
| Intel macOS and Windows, including WSL2 | Deferred | Outside the initial target set. |

The `e31aff5e` package pair passed the full installed synthetic suite and real-guest protected Native rehearsal on both first-class hosts. The pair verifier authenticated both archive families against runner-captured keys. Protected commissioning remains disabled on both first-use installations. [Exact package and review evidence](BOOTSTRAP_HANDOFF.md#independent-mvp-review-checklist)

Linux probes read/write access to `/dev/kvm` and KVM API version 12. macOS probes `kern.hv_support`, which does not verify that the helper can instantiate a VM. Launching the host helper on macOS requires the Hypervisor entitlement. [Apple Hypervisor documentation](https://developer.apple.com/documentation/hypervisor)

The installed managed native synthetic path uses macOS App Sandbox or Linux Landlock and seccomp. macOS relays the broker through an app-private listener and inherited socketpair. Linux attaches an inherited socketpair directly to a dedicated guest virtio-console port and disables vsock. Both platforms exercise unrelated host Unix socket denials and IPv4 and IPv6 TCP and UDP loopback controls. Both loopback families are required for these checks. The protected deployment qualification remains open. [Managed native confinement evidence](SECURITY_TEST_REPORT.md#linux-managed-inherited-broker)

Both installed hosts used the reviewed wall cutoff to stop a held root and delegated parent and child. Linux enforces an additional hard VMM CPU limit. The Apple-silicon Native pressure test observed that the managed CPU watchdog stopped its VMM independently of the wall alarm at a tightened test limit. The full installed watchdog smoke passed on both hosts. [Wall-time evidence](SECURITY_TEST_REPORT.md#reviewed-assignment-wall-cutoff-and-qualification-evidence) · [Sampled CPU evidence](SECURITY_TEST_REPORT.md#macos-sampled-managed-vmm-cpu-cutoff)

Signed synthetic installation and local upgrade use OS-native directory activation. Upgrade requires atomic directory exchange support on the filesystem containing the prefix. Qualification exercised the local Linux and macOS filesystems used by the shared smoke. [Upgrade evidence](SECURITY_TEST_REPORT.md#authenticated-synthetic-package-upgrade)
