#!/usr/bin/env python3
"""Director-held behavior checks, not part of a worker's default grants."""
import subprocess
import sys

usage = b"usage: record-summary (--count | --unique)\n"
records = b"  beta\nalpha\n\n beta\n"
cases = (
    ("count with blanks and repeats", ["--count"], records, 0, b"3\n", b""),
    ("unique sorted records", ["--unique"], records, 0, b"alpha\nbeta\n", b""),
    ("empty count", ["--count"], b"", 0, b"0\n", b""),
    ("empty unique", ["--unique"], b"", 0, b"", b""),
    ("invalid mode", ["--other"], b"", 2, b"", usage),
    ("missing mode", [], b"", 2, b"", usage),
    ("extra argument", ["--count", "extra"], b"", 2, b"", usage),
    ("non-UTF-8 input", ["--count"], b"\xff", 1, b"", b"record-summary: input must be UTF-8\n"),
    ("over-limit input", ["--count"], b"x" * 8193, 1, b"", b"record-summary: input exceeds 8192 bytes\n"),
    ("valid non-ASCII UTF-8", ["--unique"], "βeta\ncafé\nβeta\n".encode(), 0, "café\nβeta\n".encode(), b""),
)
for name, args, data, code, stdout, stderr in cases:
    got = subprocess.run([sys.argv[1], *args], input=data, capture_output=True,
                         env={"LC_ALL": "C"}, timeout=3, check=False)
    assert (got.returncode, got.stdout, got.stderr) == (code, stdout, stderr), name
    print(f"PASS {name}")
