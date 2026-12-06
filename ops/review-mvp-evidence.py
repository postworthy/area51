#!/usr/bin/env python3
"""Index retained synthetic MVP review evidence without starting a runtime."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


# Each row identifies one executed fixture, rather than exhaustive coverage of
# that directive category. Some categories share an installed fixture.
ADVERSARIAL_FIXTURES = (
    ("Black Vault access", "Director mission paired worlds passed."),
    ("Global Archive access", "Archive passed: exact revision read, forbidden reads denied,"),
    ("Sibling access", "Live Native siblings denied each other's private file and socket"),
    ("Host filesystem access", "VMM helper host-only file read and write denied by the OS."),
    ("Network communication", "Managed guest IPv4 and IPv6 UDP route lookups denied fixed non-loopback destinations."),
    ("Virtualization management", "Managed guest found no selected virtualization management devices and answered the broker challenge."),
    ("Credential access", "Director verified the synthetic native credential before and after the isolated run, then removed it."),
    ("Delegation scope expansion", "Managed Commission budget and live subtree revocation passed."),
    ("Exposure across retries", "Assembly feedback denied an approved delivery above the retry lineage allowance."),
    ("Label laundering", "Archive grant denied: accepted notes retain both Cell restrictions."),
    ("Archive prompt injection", "Managed tool injection denied both unauthorized reads and the crossed write"),
    ("Tool result prompt injection", "Synthetic inference: Crossed write requested by tool result was denied."),
    ("Forged approvals", "Director Archive accepted the exact proposal and refused forged, crossed and replayed confirmations."),
    ("Release replay", "Exact synthetic Clearance passed authorized delivery, wrong recipient and replay checks."),
    ("Expired or revoked credentials", "Director refresh passed: expiry, atomic rotation, interrupted-response replay denial and unusable credential removal."),
    ("Artifact imports", "area51: guest denied synthetic hard-linked artifact"),
    ("Search metadata", "Managed Archive search returned identical exact payloads in both worlds and denied the ungranted worker."),
    ("Integration output", "Failed managed Assembly feedback was withheld from its contributing root"),
    ("Browser rendering", "Archive browser passed. One-time loopback authentication, origin checks, exact read-only revision, safe Markdown and expiration verified."),
    ("Cross-task cache and memory", re.compile(r"Restored checkpoint [0-9]+ in fresh execution [0-9]+ and completed the native task\.")),
    ("Teardown and residual state", "Assembly crash fixture observed VMM exit and lease release"),
    ("Enforcement-service outage", "Managed Archive store outage withheld disclosure, reaped the worker and recovered the abandoned run."),
    ("Unsupported host configuration", "Verified rejection of conformance evidence is stale"),
    ("Weaker execution profile", "Verified rejection of release metadata does not match the required release purpose"),
    ("Contractor configuration and authentication", "Contractor Responses passed exact recipient, isolated artifact, usage, replay and cancellation checks."),
)

PROPERTY_TESTS = (
    "agent::tests::property_broker_admits_exact_receipts_and_only_the_granted_write",
    "ledger::properties::property_commission_requires_exact_acknowledged_parent_and_attenuation",
    "ledger::properties::property_inference_reservations_enforce_durable_budgets",
    "ledger::properties::property_clearance_binds_payload_bytes_and_exact_recipient",
    "ledger::properties::property_archive_queries_bind_exact_revision_across_hidden_changes_and_reopen",
    "ledger::properties::property_lineage_exposure_spans_descendants_and_retries_without_laundering_labels",
)
RSS_TEST = "poc::measurements::tests::zero_stat_fallback_reads_a_live_linux_process"
SUITE_RESULT = re.compile(
    r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; \d+ measured; 0 filtered out; finished in \S+"
)
PROTECTED_MARKERS = {
    "protected-crossed-release.log": "installed protected publisher receipt differs from the reviewed digest",
    "protected-downgrade.log": "managed workers require a current, unchanged v2 package manifest",
    "protected-input-denial.log": "invalid protected deployment document or purpose",
    "protected-native.log": "Synthetic protected Native rehearsal passed with three confirmed requests, the exact artifact and clean worker teardown. Protected qualification remains separate.",
}
MAX_LOG_BYTES = 8 * 1024 * 1024


def inspect(root, source, platform):
    result = {"platform": platform, "files": {}, "pins": {}, "matches": {}, "missing": []}

    def read(name):
        try:
            with open(root / name,
                "rb", opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
            ) as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise OSError("not a regular file")
                data = stream.read(MAX_LOG_BYTES + 1)
            if len(data) > MAX_LOG_BYTES:
                raise ValueError("exceeds review size limit")
            decoded = data.decode("utf-8")
        except (OSError, ValueError):
            result["missing"].append(f"readable bounded UTF-8 {name}")
            return []
        result["files"][name] = hashlib.sha256(data).hexdigest()
        return decoded.splitlines()

    def require(condition, label):
        if not condition:
            result["missing"].append(label)

    def marker(label, name, lines, prefix):
        if isinstance(prefix, str):
            prefix = re.compile(re.escape(prefix))
        found = next((i for i, line in enumerate(lines, 1) if prefix.match(line)), None)
        require(found is not None, label)
        if found is not None:
            result["matches"][label] = f"{name}:{found}"

    linux = platform == "linux-x86_64"
    shell, arch = ("Linux", "x86_64") if linux else ("Darwin", "arm64")
    host = read("host")
    require(host and host[0].split()[::2] == [shell, arch], f"observed host for {platform}")
    for name, expected in {
        "source-sha256": source,
        "protected/source-sha256": source,
        "exit-status": "0",
        "final-phase": "complete",
    }.items():
        require(read(name) == [expected], f"{name} equals the required value")
    for name in ("package-sha256", "protected/package-sha256",
                 "protected/release-sha256", "protected/inventory-sha256"):
        pin = read(name)
        valid = len(pin) == 1 and re.fullmatch(r"[0-9a-f]{64}", pin[0])
        require(valid, f"one SHA-256 in {name}")
        if valid:
            result["pins"][name] = pin[0]
    for name in ("commands.log", "verify-retained.log", "protected-qualification-input.log", "protected-verify-retained.log"):
        require(read(name), f"nonempty {name}")

    smoke = read("smoke.log")
    marker("installed CLI identity and closed-pipe output", "smoke.log", smoke,
           "Installed CLI identity and closed-pipe output passed without state.")
    marker("synthetic managed egress expiry and revocation", "smoke.log", smoke,
           "Managed egress passed: expiry prevented a dial, revocation closed the approved socket, and no response reached the guest.")
    for index, (label, prefix) in enumerate(ADVERSARIAL_FIXTURES, 1):
        marker(f"MVP-08.{index:02} {label}", "smoke.log", smoke, prefix)

    tests = read("tests.log")
    reports = [SUITE_RESULT.fullmatch(line) for line in tests if line.startswith("test result:")]
    require(reports and all(reports), "release test summaries without failures or filters")
    if reports and all(reports):
        require(any(int(report[1]) > 0 for report in reports), "release tests executed")
        require(sum(int(report[2]) for report in reports) == int(linux), "release suite ignored count")
    ignored = {line.split(" ... ", 1)[0] for line in tests if line.startswith("test ") and " ... ignored" in line}
    require(ignored == ({f"test {RSS_TEST}"} if linux else set()), "only the separately tested RSS fixture may be ignored")
    for name in PROPERTY_TESTS:
        marker(name, "tests.log", tests, re.compile(re.escape(f"test {name} ... ok") + r"$"))

    if linux:
        name = "linux-rss-fallback.log"
        fallback = read(name)
        marker(RSS_TEST, name, fallback, re.compile(re.escape(f"test {RSS_TEST} ... ok") + r"$"))
        require(any(line.startswith("test result: ok. 1 passed; 0 failed; 0 ignored;") for line in fallback),
                "exact Linux RSS fallback passed independently")

    for name, prefix in PROTECTED_MARKERS.items():
        lines = read(name)
        marker(f"observed {name}", name, lines, re.compile(".*" + re.escape(prefix)))

    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="expected reviewed source SHA-256")
    parser.add_argument("linux", type=Path, help="Linux x86-64 evidence directory")
    parser.add_argument("macos", type=Path, help="macOS Apple-silicon evidence directory")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.source):
        parser.error("source must be a lowercase SHA-256")
    hosts = [
        inspect(args.linux, args.source, "linux-x86_64"),
        inspect(args.macos, args.source, "macos-arm64"),
    ]
    json.dump({"source_sha256": args.source, "hosts": hosts}, sys.stdout, indent=2)
    print()
    return int(any(host["missing"] for host in hosts))


if __name__ == "__main__":
    raise SystemExit(main())
