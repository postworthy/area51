#!/usr/bin/env python3
"""Exercise the installed CLI's source-ingress denials on synthetic files."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def run(cli, expected_sha, fixture):
    assert hashlib.sha256(cli.read_bytes()).hexdigest() == expected_sha
    state = fixture / "state"
    checkout = fixture / "checkout"
    checkout.mkdir()
    outside = fixture / "outside"
    outside.mkdir()
    canary = "SYNTHETIC_OUTSIDE_CHECKOUT_CANARY"
    (outside / "outside.rs").write_text(canary)
    (checkout / "main.rs").write_text("fn main() {}\n")
    (checkout / "directory.rs").mkdir()
    os.mkfifo(checkout / "fifo.rs", 0o600)
    os.link(outside / "outside.rs", checkout / "hard.rs")
    (checkout / "link.rs").symlink_to(outside / "outside.rs")
    (checkout / "linked").symlink_to(outside, target_is_directory=True)
    root_alias = fixture / "linked-checkout"
    root_alias.symlink_to(checkout, target_is_directory=True)
    (checkout / "bad-utf8.rs").write_bytes(b"\xff")
    (checkout / "nul.rs").write_bytes(b"good\0bad")
    (checkout / "too-big.rs").write_bytes(b"x" * 4097)
    (checkout / "bound-a.rs").write_bytes(b"a" * 4096)
    (checkout / "bound-b.rs").write_bytes(b"b" * 4096)

    def invoke(*args, error=None):
        result = subprocess.run([cli, *args], capture_output=True, text=True, timeout=8)
        if error is None:
            assert result.returncode == 0, result.stderr
        else:
            assert result.returncode == 1 and error in result.stderr, result
            assert not result.stdout, result.stdout
        assert canary not in result.stdout + result.stderr
        return result.stdout

    def selector(path, name="main.rs"):
        return {"path": path, "name": name, "revision": 1}

    selection = fixture / "selection.json"
    review = fixture / "review.json"

    def write_selection(*files):
        selection.write_text(json.dumps({"program": "Ingress", "cell": "Core", "files": files}))

    def source(mode, root=checkout, error=None):
        arguments = ("source", mode, state, root, selection)
        if mode == "checkout-approve":
            arguments += (review,)
        return invoke(*arguments, error=error)

    def revisions(expected):
        with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
            assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            assert db.execute("SELECT name, body FROM named_source_revisions ORDER BY name").fetchall() == expected
            for table in ("executions", "inference_requests", "named_source_disclosures"):
                assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone() == (0,)

    invoke("init", state)
    invoke("program", "create", state, "Ingress")
    invoke("cell", "create", state, "Ingress", "Core")
    canonical_path = "invalid canonical checkout-relative file path"
    regular_file = "checkout input must be a singly linked regular file"
    text_file = "checkout input must be UTF-8 text without NUL bytes"
    cases = [
        ("parent selector", canonical_path, selector("../outside/outside.rs")),
        ("absolute selector", canonical_path, selector(str(outside / "outside.rs"))),
        ("alternate separator", canonical_path, selector("main\\file.rs")),
        ("Unicode NFC", canonical_path, selector("caf\u00e9.rs")),
        ("Unicode NFD", canonical_path, selector("cafe\u0301.rs")),
        ("file symlink", regular_file, selector("link.rs")),
        ("hardlink", regular_file, selector("hard.rs")),
        ("FIFO", regular_file, selector("fifo.rs")),
        ("directory as file", regular_file, selector("directory.rs")),
        ("invalid UTF-8", text_file, selector("bad-utf8.rs")),
        ("embedded NUL", text_file, selector("nul.rs")),
        ("per-file limit", "exceeds its byte limit", selector("too-big.rs")),
        ("case collision", "paths must be unique", selector("main.rs"), selector("MAIN.rs", "other.rs")),
        ("source name collision", "source names must be unique", selector("main.rs"), selector("bound-a.rs")),
        ("aggregate limit", "byte bound", selector("bound-a.rs", "a.rs"), selector("bound-b.rs", "b.rs"), selector("main.rs")),
    ]
    review.write_text("")
    for description, error, *files in cases:
        write_selection(*files)
        source("checkout-preview", error=error)
        source("checkout-approve", error=error)
        revisions([])
        print(f"Both entry points denied {description}")

    for description, root, path in (
        ("checkout root symlink", root_alias, "main.rs"),
        ("intermediate directory symlink", checkout, "linked/outside.rs"),
    ):
        write_selection(selector(path))
        for mode in ("checkout-preview", "checkout-approve"):
            source(mode, root=root, error="os error")
        revisions([])
        print(f"Both entry points denied {description}")

    write_selection(selector("main.rs"))
    review.write_text(source("checkout-preview"))
    original = (checkout / "main.rs").read_text()
    (checkout / "main.rs").write_text("fn main() { /* changed */ }\n")
    source("checkout-approve", error="differ from the exact review")
    revisions([])
    (checkout / "main.rs").write_text(original)
    source("checkout-approve")
    revisions([("main.rs", original)])
    print("Changed bytes denied. Restored exact bytes staged successfully.")

    (checkout / "main.rs").write_text("fn main() { /* conflict */ }\n")
    write_selection(selector("bound-a.rs", "a.rs"), selector("main.rs"))
    review.write_text(source("checkout-preview"))
    source("checkout-approve", error="stored named source revision differs")
    revisions([("main.rs", original)])
    print("Immutable revision conflict rolled back the complete staged selection.")
    print(f"Verified installed CLI SHA-256 {expected_sha}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="area51-checkout-ingress-") as workspace:
        run(Path(sys.argv[1]).resolve(strict=True), sys.argv[2], Path(workspace))
