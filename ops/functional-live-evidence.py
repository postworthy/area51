#!/usr/bin/env python3
"""Verify exact historical Linux evidence or capture a preapproved Mac Claude result.

The result manifest describes observations, not authorization or hardware attestation.
A historical pass never qualifies a different package, provider, host, or account.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys

LINUX_SOURCE = "9a43ce120d66dd044cacf781ff01678bc0f677a4e6549e03a64a6dcf0a86d7d3"
LINUX_ARCHIVE = "d39203c4186a11ff6f59c22bc20103e3fa0bd4515c413a5cd18aded89e07d7ae"
LINUX_PACKAGE = "8aeb7ac40ea776d61a7d319f3ca53f7a8a0f904994b02454a66d9d260fb71395"
LINUX_RECORD = "d77e8e0fd8fe7f078a4589fa4390db366076d4ebbaa89147ea1639fe63f2fdc5"
LINUX_PUBLISHER = "f9206b2c17fc7acbee240b55cef7549c010eebc78dc0218fbcd763a013f6ba4a"
LINUX_REVIEWER = "bb619aa6ab7ef6da0032f8a8f4c267b018cc81a178953ac84891d7c1c58d6d5c"
LINUX_EXPECTED = {
    "native": (106, 3, ((210, 51), (304, 13)),
               "40ca25d7bed8792092359ee42b0e75736b7e767c87e0b95972549960adee98db"),
    "contractor": (107, 1, ((92, 48),),
                   "26d907b8500d2b8ba9ec8e20e9f116b333c051ad0d62be7198d89e1011e396d4"),
}
HISTORICAL_FILES = {
    f"{route}.{file}"
    for route in LINUX_EXPECTED
    for file in ("log", "exit-status", "usage", "operations")
} | {
    f"mac/{fixture}.{file}"
    for fixture in ("claude-credential-read-denial", "claude-read-scope")
    for file in ("log", "exit-status")
}
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_RECORD = 1024 * 1024
ATTACHMENT_FILES = {"mac-claude-result.json", "evidence.sha256"}
ORG_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class EvidenceError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def canonical_json(document):
    return (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "evidence must be a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def bounded_read(path):
    with open_regular(path) as stream:
        data = stream.read(MAX_RECORD + 1)
    require(len(data) <= MAX_RECORD, "evidence exceeds the record size limit")
    return data


def file_digest(path):
    result = hashlib.sha256()
    with open_regular(path) as stream:
        while block := stream.read(1024 * 1024):
            result.update(block)
    return result.hexdigest()


def check_manifest(root):
    data = bounded_read(root / "evidence.sha256")
    require(digest(data) == LINUX_RECORD, "historical evidence manifest digest differs")
    require(not (root / "mac").is_symlink(), "historical evidence directory must not be a symlink")
    retained = {}
    for line in data.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "invalid historical manifest line")
        expected, name = match.groups()
        require(name in HISTORICAL_FILES and name not in retained,
                "unexpected or repeated historical evidence file")
        retained[name] = bounded_read(root / name)
        require(digest(retained[name]) == expected, "historical evidence content digest differs")
    require(retained.keys() == HISTORICAL_FILES, "historical manifest does not cover exact evidence")
    return retained


def route_observation(route, retained):
    assignment, max_requests, expected_tokens, artifact = LINUX_EXPECTED[route]
    require(retained[f"{route}.exit-status"] == b"0\n", "historical route did not exit zero")
    usage = retained[f"{route}.usage"].decode("utf-8").splitlines()
    operations = [
        json.loads(line) for line in retained[f"{route}.operations"].splitlines()
    ]
    for line in (
        f"Assignment {assignment} | clamp.rs revision 4",
        'Model "gpt-6.1-sol"',
        'Destination "https://api.openai.com/v1/responses"',
        f"Package manifest SHA-256 {LINUX_PACKAGE}",
        f"Requests {max_requests} | confirmed token threshold 4096",
    ):
        require(usage.count(line) == 1, "historical usage differs from the reviewed route")
    marker = "Managed synthetic native worker" if route == "native" else "Managed synthetic Codex Contractor"
    require(usage.count(marker) == 1, "historical runtime marker differs")
    requests = [
        re.fullmatch(r"Inference request (\d+) \| execution 1 \| approval 1 \| confirmed \| input (\d+) \| output (\d+)", line)
        for line in usage if line.startswith("Inference request ")
    ]
    require(all(requests), "historical route contains a non-confirmed request")
    actual_requests = [tuple(int(field) for field in request.groups()) for request in requests]
    require(actual_requests == [(n, *tokens) for n, tokens in enumerate(expected_tokens, 1)],
            "historical confirmed usage differs")
    require(operations and all(op["assignment"] == assignment and op["execution"] == 1
                              for op in operations), "historical execution binding differs")
    for epoch in ("reserved", "confirmed"):
        require({op["id"] for op in operations
                 if op["kind"] == "inference-request" and op["phase"] == epoch}
                == {f"inference-request:{n}:{epoch}" for n in range(1, len(requests) + 1)},
                "historical inference journal and usage disagree")
    require(sum(op["kind"] == "managed" and op["phase"] == "completed" for op in operations) == 1,
            "historical route lacks exact completed execution")
    require(
        sum(op["kind"] == "contractor" and op["phase"] == "bound" for op in operations)
        == int(route == "contractor"),
        "historical Contractor binding differs",
    )
    published = [op["artifact"] for op in operations
                 if op["kind"] == "artifact" and op["phase"] == "published"]
    require(len(published) == 1 and published[0]["sha256"] == artifact
            and published[0]["file"] == "clamp.rs" and published[0]["revision"] == 4,
            "historical artifact receipt differs")
    return {
        "artifact_sha256": artifact,
        "assignment_id": assignment,
        "confirmed_requests": len(requests),
        "confirmed_tokens": sum(sum(tokens) for tokens in expected_tokens),
        "execution_id": 1,
        "exit_status": 0,
        "route": "native" if route == "native" else "codex-contractor",
    }


def verify_archive(verifier, handoff, archive, publisher, reviewer):
    # Only a separately trusted verifier is executed, never an executable from
    # the as-yet-unverified package or its evidence archive.
    result = subprocess.run(
        [verifier.absolute(), "handoff", "verify-archived-package", handoff, archive, publisher, reviewer],
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
    )
    require(result.returncode == 0, "independent signed package verification failed")


def verify_linux(args):
    data = check_manifest(args.record)
    require(file_digest(args.qualifier / "area51-synthetic-linux-x86_64.tar.gz") == LINUX_ARCHIVE,
            "historical archive digest differs")
    handoff = args.qualifier / "handoff"
    package = bounded_read(handoff / "PACKAGE-MANIFEST")
    require(digest(package) == LINUX_PACKAGE, "historical package manifest digest differs")
    require(package.splitlines()[:3] == [
        b"AREA51 synthetic package v2", b"platform linux-x86_64",
        f"source-sha256 {LINUX_SOURCE}".encode("ascii"),
    ], "historical source or platform binding differs")
    require(bounded_read(args.qualifier / "source-sha256") == f"{LINUX_SOURCE}\n".encode("ascii"),
            "historical qualifier source differs")
    require(bounded_read(args.qualifier / "exit-status") == b"0\n"
            and bounded_read(args.qualifier / "final-phase") == b"complete\n",
            "historical qualifier did not complete")
    publisher = args.pins / "linux-publisher.pub"
    reviewer = args.pins / "linux-reviewer.pub"
    require(file_digest(publisher) == LINUX_PUBLISHER and file_digest(reviewer) == LINUX_REVIEWER,
            "historical independently captured signing pins differ")
    verify_archive(args.verifier, handoff, args.qualifier / "area51-synthetic-linux-x86_64.tar.gz",
                   publisher, reviewer)
    account_lines = [
        [line for line in data[f"{route}.usage"].splitlines() if line.startswith(b"Account ")]
        for route in LINUX_EXPECTED
    ]
    require(all(len(lines) == 1 for lines in account_lines) and account_lines[0] == account_lines[1],
            "historical routes are not bound to one recorded registration")
    return {
        "account_scope": "previously-authorized-personal-linux",
        "archive_sha256": LINUX_ARCHIVE,
        "evidence_manifest_sha256": LINUX_RECORD,
        "package_manifest_sha256": LINUX_PACKAGE,
        "platform": "linux-x86_64",
        "provider": "openai",
        "schema": "area51-functional-live-evidence-v1",
        "source_sha256": LINUX_SOURCE,
        "tests": [route_observation(route, data) for route in LINUX_EXPECTED],
    }


def result_document(source, archive, review, artifact, assignment, execution):
    return {
        "account_scope": "retained-work-claude",
        "archive_sha256": archive,
        "artifact_sha256": artifact,
        "assignment_id": assignment,
        "execution_id": execution,
        "exit_status": 0,
        "platform": "macos-arm64",
        "provider": "anthropic",
        "review_sha256": review,
        "schema": "area51-functional-live-evidence-v1",
        "source_sha256": source,
        "terminal_state": "completed",
    }


def require_sha256(value):
    require(SHA256.fullmatch(value) is not None, "expected a lowercase SHA-256 pin")


def verify_attachment(args):
    for pin in (args.source, args.review, args.artifact):
        require_sha256(pin)
    require(args.evidence.is_dir() and not args.evidence.is_symlink(),
            "attachment must be a directory, not a symlink")
    require({path.name for path in args.evidence.iterdir()} == ATTACHMENT_FILES,
            "attachment must contain exactly the result and its manifest")
    raw = bounded_read(args.evidence / "mac-claude-result.json")
    manifest = bounded_read(args.evidence / "evidence.sha256")
    require(manifest == f"{digest(raw)}  mac-claude-result.json\n".encode("ascii"),
            "attachment manifest digest differs")
    result = json.loads(raw)
    require(isinstance(result, dict), "invalid attachment result")
    assignment, execution = result.get("assignment_id"), result.get("execution_id")
    require(type(assignment) is int and 0 < assignment < 2**63
            and type(execution) is int and 0 < execution < 2**63,
            "attachment must identify a valid Assignment and execution")
    expected = result_document(args.source, file_digest(args.archive), args.review, args.artifact,
                               assignment, execution)
    require(raw == canonical_json(expected),
            "attachment result is not the exact bound, completed Mac Claude result")
    return expected


def verify_mac_install(args):
    package = bounded_read(args.handoff / "PACKAGE-MANIFEST")
    lines = package.splitlines()
    require(lines[:3] == [b"AREA51 synthetic package v2", b"platform macos-arm64",
                          f"source-sha256 {args.source}".encode("ascii")],
            "selected Mac package source or platform differs")
    require(file_digest(args.archive) == args.archive_sha256, "selected Mac archive digest differs")
    verify_archive(args.verifier, args.handoff, args.archive, args.publisher, args.reviewer)
    require(package == bounded_read(args.install / "PACKAGE-MANIFEST"),
            "installed manifest differs from the independently verified Mac package")
    entries = [line for line in lines if line.startswith(b"file ./area51 ")]
    require(len(entries) == 1, "signed manifest does not identify one AREA51 executable")
    fields = entries[0].decode("ascii").split(" ")
    require(len(fields) == 4 and SHA256.fullmatch(fields[-1]) is not None,
            "invalid installed executable entry")
    binary = (args.install / "area51").absolute()
    require(file_digest(binary) == fields[-1], "installed AREA51 executable digest differs")
    package_check = Path(__file__).resolve().with_name("package-synthetic.sh")
    run_bounded(["/bin/bash", package_check, "verify", args.install.absolute(), args.source],
                args.install.absolute())
    return binary


def run_bounded(command, cwd):
    with subprocess.Popen(command, cwd=cwd, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        data = child.stdout.read(MAX_RECORD + 1)
        child.stdout.close()
        status = child.wait()
    require(len(data) <= MAX_RECORD and status == 0,
            "AREA51 rejected a preflight or did not complete (no result attached)")
    return data


def receipt_execution(raw, assignment, review, artifact):
    require(raw.endswith(b"\n"), "expected one terminal JSON receipt")
    diagnostics = (b"Managed ", b"VMM helper ", b"App Sandbox ", b"Retained Claude Assignment: ")
    json_lines = []
    for line in raw.splitlines():
        if line.startswith(diagnostics):
            continue
        require(line.startswith(b"{"), "unexpected terminal output (not retained)")
        json_lines.append(line)
    require(len(json_lines) == 1, "expected one terminal JSON receipt")
    def no_duplicate_fields(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "terminal receipt has duplicate fields")
        return result

    receipt = json.loads(json_lines[0], object_pairs_hook=no_duplicate_fields)
    require(isinstance(receipt, dict), "invalid terminal receipt")
    execution = receipt.get("execution_id")
    require(type(execution) is int and 0 < execution < 2**63,
            "terminal receipt has no valid execution ID")
    require(type(receipt.get("assignment_id")) is int and receipt == {
        "artifact_sha256": artifact,
        "assignment_id": assignment,
        "execution_id": execution,
        "review_sha256": review,
        "schema": "area51-retained-claude-assignment-receipt-v1",
        "terminal_state": "completed",
    }, "terminal receipt differs from the exact reviewed completed result")
    return execution


def mac_launch(args):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "the approved work Claude route may only run on the authorized Apple-silicon Mac")
    for pin in (args.source, args.archive_sha256, args.review, args.artifact):
        require_sha256(pin)
    require(args.execute_approved_work_claude, "explicit work Claude execution consent is required")
    require(ORG_UUID.fullmatch(args.organization) and args.organization != "00000000-0000-0000-0000-000000000000",
            "expected the exact reviewed work organization UUID")
    require(0 < args.assignment < 2**63, "invalid synthetic Assignment ID")
    review = bounded_read(args.approved_review)
    require(digest(review) == args.review, "approved review bytes do not match the Director's independent pin")
    binary = verify_mac_install(args)
    state = args.state.resolve(strict=True)
    evidence = args.evidence.resolve()
    require(state != evidence and state not in evidence.parents
            and args.install.resolve() not in evidence.parents,
            "write evidence outside the private Director state and installed package")
    operands = [state, str(args.assignment), args.organization]
    current = run_bounded([binary, "contractor", "claude-assignment-preview", *operands], state)
    require(current == review, "current scope differs from the exact approved work Claude review")
    # Never perform approval, enrollment, refresh, profile discovery or a fallback.
    # The product must check the same digest under its single-use admission gate.
    evidence.mkdir(mode=0o700)
    response = run_bounded([binary, "contractor", "claude-assignment-run", *operands, args.review], state)
    execution = receipt_execution(response, args.assignment, args.review, args.artifact)
    result = result_document(args.source, args.archive_sha256, args.review, args.artifact,
                             args.assignment, execution)
    raw = canonical_json(result)
    for name, data in (("mac-claude-result.json", raw),
                       ("evidence.sha256", f"{digest(raw)}  mac-claude-result.json\n".encode("ascii"))):
        with (evidence / name).open("xb") as stream:
            stream.write(data)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="verb", required=True)
    linux = sub.add_parser("verify-historical-linux", help="verify the exact existing Linux observations")
    linux.add_argument("verifier", type=Path, help="separately trusted AREA51 executable")
    linux.add_argument("record", type=Path, help="retained 9a43ce12 live-run evidence")
    linux.add_argument("qualifier", type=Path, help="retained Linux 9a43ce12 qualifier evidence")
    linux.add_argument("pins", type=Path, help="independently captured 9a43ce12 Linux signing pins")
    attach = sub.add_parser("verify-attachment", help="check a result against independent reviewed pins")
    attach.add_argument("source", help="selected signed source SHA-256 from the package verifier")
    attach.add_argument("archive", type=Path, help="selected Mac archive, independently signature-verified")
    attach.add_argument("review", help="independently approved review SHA-256")
    attach.add_argument("artifact", help="independently approved expected artifact SHA-256")
    attach.add_argument("evidence", type=Path, help="trusted Mac run's evidence directory")
    mac = sub.add_parser("run-approved-mac-claude", help="run one previously approved synthetic work Claude Assignment")
    for name in ("verifier", "install", "archive", "handoff", "publisher", "reviewer", "state",
                 "approved-review", "evidence"):
        mac.add_argument(f"--{name}", type=Path, required=True)
    for name in ("source", "archive-sha256", "organization", "review", "artifact"):
        mac.add_argument(f"--{name}", required=True)
    mac.add_argument("--assignment", type=int, required=True)
    mac.add_argument("--execute-approved-work-claude", action="store_true")
    args = parser.parse_args()
    try:
        os.umask(0o077)
        operation = {"verify-historical-linux": verify_linux, "verify-attachment": verify_attachment,
                     "run-approved-mac-claude": mac_launch}[args.verb]
        sys.stdout.buffer.write(canonical_json(operation(args)))
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as error:
        if isinstance(error, EvidenceError):
            print(f"functional live evidence: {error}", file=sys.stderr)
        else:
            # File paths, opaque review fields and provider replies are not diagnostics.
            print("functional live evidence: could not read or verify the required material", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
