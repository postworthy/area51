#!/usr/bin/env python3
"""Offline coordinator tests. No real host, archive signature, account, SSH, or guest."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("functional_mvp", Path(__file__).with_name("functional-mvp.py"))
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
SOURCE, TRANSFER = "a" * 64, "b" * 64


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def complete(path):
    put(path / "exit-status", "0")
    put(path / "final-phase", "complete")


def public_tar(name, *, link=False, duplicate=False):
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        info = tarfile.TarInfo(name)
        if link:
            info.type = tarfile.SYMTYPE
            info.linkname = "/unrelated"
            archive.addfile(info)
        else:
            info.size = 3
            for _ in range(2 if duplicate else 1):
                archive.addfile(info, io.BytesIO(b"a51"))
    payload.seek(0)
    return payload


class MockBatch(M.Batch):
    def __init__(self, path, max_attempts=2, failed_mac=False):
        self.failed_mac = failed_mac
        self.calls = []
        self.mac_states = {}
        super().__init__(path, {"source_sha256": SOURCE, "max_attempts": max_attempts,
                                "token": "a" * 24})

    def stage(self):
        self.transfer = TRANSFER
        self.state["transfer_sha256"] = TRANSFER
        self.state["phase"] = "hosts"
        put(self.freeze / "source-inventory", "mock pin only")

    def local_launch(self, attempt):
        self.calls.append(("linux", int(attempt.name)))
        self.fake_host(attempt, "linux", 0)

    def remote(self, mode, number, *args):
        assert mode == "query", (mode, args)
        self.calls.append((mode, number))
        value = self.mac_states.get(number, "missing")
        if isinstance(value, Exception):
            raise value
        return value

    def mac_launch(self, number):
        self.calls.append(("macos", number))
        self.mac_states[number] = "terminal 9 qualification" if self.failed_mac and number == 1 else "terminal 0 complete"

    def mac_collect(self, number, attempt):
        self.calls.append(("collect", number))
        self.fake_host(attempt, "macos", 9 if self.failed_mac and number == 1 else 0)

    @staticmethod
    def fake_host(attempt, host, code):
        put(attempt / "supervisor.exit-status", str(code))
        put(attempt / "supervisor.final-phase", "qualification" if code else "complete")
        if code:
            put(attempt / "supervisor.log", "mock retained failure")
            return
        run = attempt / "run"
        evidence = run / "evidence"
        complete(run)
        complete(evidence)
        put(run / "source-sha256", SOURCE)
        put(run / "transfer-sha256", TRANSFER)
        put(evidence / "source-sha256", SOURCE)
        ordinary = put(evidence / f"area51-synthetic-{M.PLATFORMS[host]}.tar.gz", f"ordinary {host}")
        protected = put(evidence / "protected" / f"area51-protected-{M.PLATFORMS[host]}.tar.gz",
                        f"protected {host}")
        put(evidence / "package-sha256", M.sha(ordinary))
        put(evidence / "protected/package-sha256", M.sha(protected))
        put(evidence / "protected/release-sha256", "c" * 64)
        put(evidence / "protected-native.log", M.MARKER)
        put(evidence / "handoff/PACKAGE-MANIFEST", "file ./area51 700 " + "d" * 64)
        for kind, names in M.SUBFILES.items():
            folder = evidence / "functional" / kind
            complete(folder)
            for name in names:
                put(folder / name, "d" * 64 if name == "cli-sha256" else name)
            manifest = "\n".join(f"{M.sha(folder / name)}  {name}" for name in sorted(names |
                                   {"exit-status", "final-phase"}))
            put(folder / "evidence.sha256", manifest)

    def cryptographic_pair(self, hosts):
        self.calls.append(("pair", tuple(hosts)))
        complete(self.root / "pair")
        (self.root / "public-pins").mkdir(exist_ok=True)
        return put(self.root / "test-verifier", "not an executable or signed binary")

    def frozen(self, path):
        return Path(path)

    def verify_live(self, verifier, archives, attachment=None, review=None, artifact=None):
        (self.root / "live-evidence").mkdir(exist_ok=True)
        self.criterion("FM-05", "BLOCKED", reason="mock fixture has no live evidence")


class CoordinatorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(M.time, "sleep").start()

        def checked(command, log, *args, **kwargs):
            self.assertIn("review-mvp-evidence.py", str(command[2]))
            put(log, '{"mock": true}')

        mock.patch.object(M, "checked", checked).start()

    def test_retry_on_terminal_failure_preserves_first_attempt(self):
        coordinator = MockBatch(self.out, failed_mac=True)
        self.assertEqual(2, coordinator.execute())
        self.assertEqual("BLOCKED", coordinator.state["status"])
        self.assertEqual(["PASS"] * 4 + ["BLOCKED"] * 2,
                         [coordinator.state["criteria"][f"FM-{i:02}"]["status"] for i in range(1, 7)])
        self.assertEqual([("macos", 1), ("macos", 2)], [c for c in coordinator.calls if c[0] == "macos"])
        self.assertEqual("9", M.line(self.out / "attempts/macos/1/supervisor.exit-status"))
        self.assertTrue((self.out / "evidence.sha256").exists())

    def test_resumes_lost_mac_transport_without_duplicate_hardware(self):
        coordinator = MockBatch(self.out)
        coordinator.mac_states[1] = M.Transport("simulated SSH interruption")
        self.assertEqual(2, coordinator.execute())
        self.assertFalse(any(call[0] == "macos" for call in coordinator.calls))
        self.assertTrue((self.out / "attempts/linux/1/supervisor.exit-status").exists())
        restarted = MockBatch(self.out)
        # Simulate a remote launch that happened before the transport was lost.
        restarted.mac_states[1] = "terminal 0 complete"
        self.assertEqual(2, restarted.execute())
        self.assertIn(("collect", 1), restarted.calls)
        self.assertNotIn(("macos", 1), restarted.calls)
        self.assertNotIn(("linux", 1), restarted.calls)

    def test_missing_terminal_is_not_retried(self):
        coordinator = MockBatch(self.out)
        coordinator.mac_states[1] = "interrupted"
        self.assertEqual(1, coordinator.execute())
        self.assertFalse(any(call[0] == "macos" for call in coordinator.calls))
        self.assertEqual("FAIL", coordinator.state["criteria"]["FM-01"]["status"])

    def test_two_candidate_scopes_do_not_allow_credential_transfer(self):
        self.assertIn("run/evidence/handoff/publisher.pub", M.allowed("macos-arm64"))
        self.assertNotIn("run/evidence/protected/signer/publisher.key", M.allowed("macos-arm64"))
        for number, (name, link, duplicate) in enumerate([
            ("../credentials", False, False),
            ("run/evidence/unknown.log", False, False),
            ("run/evidence/tests.log", True, False),
            ("run/evidence/tests.log", False, True),
        ]):
            output = self.out / str(number)
            output.mkdir()
            with self.assertRaises(M.Failure):
                M.extract_public(public_tar(name, link=link, duplicate=duplicate), output,
                                 M.allowed("macos-arm64"))

    def test_checked_terminal_records_must_be_in_manifest(self):
        folder = self.out / "retention"
        complete(folder)
        note = put(folder / "run.log", "mock backup")
        put(folder / "evidence.sha256", f"{M.sha(note)}  run.log")
        with self.assertRaises(M.Failure):
            M.verify_step(folder, {"run.log"})

    def test_source_cache_and_attach_validation(self):
        for path in ("../anything", "target/sub/../outside", "target/./local", "/tmp"):
            with self.assertRaises(M.argparse.ArgumentTypeError):
                M.valid_mac_cache(path)
        self.assertEqual("target/one/cache", M.valid_mac_cache("target/one/cache"))
        for script in (M.WORKER, M.REMOTE):
            subprocess.run(("/bin/bash", "-n"), input=script.encode(), check=True)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            M.parse(["attach-live", str(self.out), "/tmp"])

    def test_mac_destination_is_explicit_and_cannot_add_ssh_options(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            M.parse(["run", str(self.out)])
        for invalid in (None, "-oProxyCommand=bogus", "tester@-bad", "host:22", "host\nother"):
            with self.assertRaises(M.argparse.ArgumentTypeError):
                M.valid_mac_ssh_host(invalid)
        for invalid in (None, "0", "65536", "-22", "22 other"):
            with self.assertRaises(M.argparse.ArgumentTypeError):
                M.valid_mac_ssh_port(invalid)
        parsed = M.parse(["run", str(self.out), "--mac-ssh-host", "tester@mac.example.test",
                          "--mac-ssh-port", "2222"])
        coordinator = MockBatch(self.out)
        coordinator.config.update(mac_ssh_host=parsed.mac_ssh_host, mac_ssh_port=parsed.mac_ssh_port)
        args = coordinator.remote_args("query", 1)
        self.assertEqual(("-p", "2222", "tester@mac.example.test"), args[-4:-1])
        self.assertIn("-oStrictHostKeyChecking=yes", args)
        self.assertIn("-oForwardAgent=no", args)

    def test_automatic_work_mode_launches_once_and_uses_separate_review_receipt(self):
        coordinator = MockBatch(self.out)
        coordinator.config.update(work_org="1a2b3c4d-1234-1234-1234-1234567890ab", work_assignment="73")
        run = self.out / "attempts/macos/1/run"
        coordinator.state["hosts"]["macos"].update(selected_path=str(run), ordinary_sha256="9" * 64)
        put(run / "evidence/protected/verifier-sha256", "8" * 64)
        put(self.out / "public-pins/macos-publisher.pub", "fixture-publisher")
        put(self.out / "public-pins/macos-reviewer.pub", "fixture-reviewer")
        helper = put(self.out / "pinned-helper", "offline test, do not execute")
        coordinator.frozen = lambda path: helper
        statuses = iter(("staged", "running 104", "terminal 0 complete"))
        calls = []

        def remote(mode, number, *args):
            calls.append((mode, number, args))
            return next(statuses) if mode == "live-query" else "started 104"

        def collect(mode, number, path, allowed):
            self.assertEqual("live-collect", mode)
            self.assertEqual(1, number)
            self.assertEqual(M.LIVE_FILES, allowed)
            complete(path)
            put(path / "result/approved-review-sha256", "7" * 64)
            put(path / "result/evidence/mac-claude-result.json",
                '{"assignment_id": 73, "review_sha256": "untrusted-result-value-ignored-for-approval"}')

        coordinator.remote = remote
        coordinator.collect_remote = collect
        live = self.out / "live-evidence"
        staged, receipt, artifact = coordinator.run_work_claude(live)
        self.assertEqual(live / "mac-observed/result/evidence", staged)
        self.assertEqual("7" * 64, receipt)
        self.assertEqual(M.LIVE_ARTIFACT, artifact)
        launches = [item for item in calls if item[0] == "live-launch"]
        self.assertEqual(1, len(launches))
        self.assertEqual(coordinator.config["work_org"], launches[0][2][0])
        self.assertEqual("73", launches[0][2][1])
        # No second remote call after terminal collection, even on resume.
        self.assertEqual((staged, receipt, artifact), coordinator.run_work_claude(live))
        self.assertEqual(4, len(calls))
        put(staged / "mac-claude-result.json", '{"assignment_id": 74}')
        with self.assertRaises(M.Failure):
            coordinator.run_work_claude(live)

    def test_unknown_live_outcome_has_no_retry(self):
        coordinator = MockBatch(self.out)
        coordinator.config.update(work_org="1a2b3c4d-1234-1234-1234-1234567890ab", work_assignment="73")
        run = self.out / "attempts/macos/1/run"
        coordinator.state["hosts"]["macos"].update(selected_path=str(run), ordinary_sha256="9" * 64)
        calls = []
        coordinator.remote = lambda mode, number, *args: calls.append(mode) or "interrupted"
        with self.assertRaises(M.Transport):
            coordinator.run_work_claude(self.out / "live-evidence")
        self.assertEqual(["live-query"], calls)

    def test_real_scoped_remote_allowlist_collector_script_offline(self):
        home = self.out / "fake-home"
        token = "a" * 24
        workspace = home / "code/area51"
        package = workspace / "target/functional-mvp" / token / "attempt-1"
        put(package / "supervisor.exit-status", "0")
        put(package / "supervisor.final-phase", "complete")
        put(package / "run/evidence/tests.log", "bounded public evidence")
        put(package / "run/evidence/protected/signer/publisher.key", "secret fixture must stay local")
        binary = put(self.out / "bin/uname", '#!/bin/sh\n[ "$1" = -s ] && echo Darwin || echo arm64')
        binary.chmod(0o700)
        process = subprocess.run(("/bin/bash", "-s", "--", "collect", token, "1",
                                  "supervisor.exit-status", "run/evidence/tests.log"),
                                 input=M.REMOTE.encode(), capture_output=True, check=True,
                                 env={"HOME": str(home), "PATH": f"{binary.parent}:/usr/bin:/bin"})
        output = self.out / "allowlisted"
        output.mkdir()
        M.extract_public(io.BytesIO(process.stdout), output, M.allowed("macos-arm64"))
        self.assertTrue((output / "run/evidence/tests.log").is_file())
        self.assertFalse((output / "run/evidence/protected/signer/publisher.key").exists())

    def test_attachment_reads_retained_host_only(self):
        coordinator = MockBatch(self.out)
        selected = {}
        for host in M.PLATFORMS:
            attempt = coordinator.attempt_dir(host, 1)
            coordinator.fake_host(attempt, host, 0)
            selected[host] = {"attempts": [], "selected_path": str(attempt / "run")}
        self.assertEqual(2, coordinator.execute(previous={"hosts": selected}))
        self.assertFalse(any(call[0] in {"query", "macos", "linux", "collect"} for call in coordinator.calls))


if __name__ == "__main__":
    unittest.main()
