#!/usr/bin/env python3
"""Compare selected Program browser responses around unrelated source changes."""

import hashlib
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile


def run(cli, expected_sha, helper, fixture):
    assert hashlib.sha256(cli.read_bytes()).hexdigest() == expected_sha
    probes = runpy.run_path(str(helper))
    terminal = probes["terminal"]
    browser_session = probes["archive_session"]
    request = probes["request"]
    denied = probes["check_denied"]
    submit = probes["submit_archive"]
    state = fixture / "state"
    ledger = state / "disclosures.sqlite3"
    chosen = "Selected"
    hidden = "OutsideIngress"

    def command(*args, stdin=None):
        return subprocess.run(
            [cli, *args], input=stdin, check=True, capture_output=True, timeout=10
        ).stdout

    def publish(world, index):
        marker = f"PRIVATE_SOURCE_WORLD_{world}_{index}"
        draft = fixture / "source.json"
        draft.write_text(json.dumps({
            "program": hidden, "cell": "Core", "file": f"{world}-{index}.rs",
            "revision": 1, "contents": marker,
        }))
        command("source", "publish-named", state, draft)
        return marker.encode()

    def page(entry, index, cookie):
        status, headers, body = request(entry, index, cookie)
        assert status == 200
        assert headers["Cache-Control"] == "no-store"
        assert "form-action 'none'" in headers["Content-Security-Policy"]
        assert all(marker not in body for marker in hidden_bytes)
        return body

    def check_routes(entry, index, cookie):
        for route in (
            "source", "source/publish", "source/publish-named",
            "source/checkout-preview", "source/checkout-approve",
            "program-resources?program=OutsideIngress", "archive", "operations",
        ):
            denied(request(entry, index + route, cookie))
            denied(submit(entry, index + route, cookie, b"confirmation=" + b"0" * 64))

    command("init", state)
    for program in (chosen, hidden):
        command("program", "create", state, program)
        command("cell", "create", state, program, "Core")
    command("program", "memory-limit", state, chosen, "768")
    command("program", "memory-limit", state, hidden, "1536")
    hidden_bytes = {hidden.encode(), b"1536", b"1792", publish("first", 1)}

    baseline = ledger.read_bytes()
    with terminal([cli, "program", "browse-resources", state, chosen]) as (master, _):
        entry, index, cookie = browser_session(master)
        original = page(entry, index, cookie)
        assert b"Program Selected" in original and b"limit 768 MiB" in original
        check_routes(entry, index, cookie)
        assert ledger.read_bytes() == baseline

        for index_value in range(1, 4):
            hidden_bytes.add(publish("second", index_value))
        mission = b"PRIVATE_MISSION_WORLD_SECOND"
        command("mission", "record", state, hidden, "0", stdin=mission)
        hidden_bytes.add(mission)
        command("program", "memory-limit", state, hidden, "1792")
        changed = ledger.read_bytes()
        assert changed != baseline
        assert page(entry, index, cookie) == original
        check_routes(entry, index, cookie)
        assert ledger.read_bytes() == changed
        print("Selected Program response stayed byte-identical after unrelated source, mission and budget changes.")
        print("Eight unapproved routes returned uniform denials for GET and POST before and after the changes.")

        command("program", "memory-limit", state, chosen, "1024")
        authorized = ledger.read_bytes()
        current = page(entry, index, cookie)
        assert current == original.replace(b"limit 768 MiB", b"limit 1024 MiB")
        assert ledger.read_bytes() == authorized
        print("Changing the selected Program's own limit changed only the expected displayed value.")

    with sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
        assert db.execute("SELECT COUNT(*) FROM named_source_revisions").fetchone() == (4,)
        for table in ("executions", "inference_requests", "named_source_disclosures"):
            assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)
    print("Browser requests left the ledger byte-identical and recorded no source disclosures or inference.")
    print(f"Verified installed CLI SHA-256 {expected_sha}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="area51-browser-source-scope-") as workspace:
        run(Path(sys.argv[1]).resolve(strict=True), sys.argv[2], Path(sys.argv[3]).resolve(strict=True), Path(workspace))
