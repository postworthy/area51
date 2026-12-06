"""Exercise the installed synthetic Director console and loopback Archive."""

from contextlib import ExitStack, contextmanager
import fcntl
from html import unescape
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import pty
import re
import select
import sqlite3
import struct
import subprocess
import sys
import termios
import time
from urllib.parse import urlsplit


PROMPT = b"director> "


@contextmanager
def terminal(args, *, size=None, env=None):
    master, slave = pty.openpty()
    process = None
    try:
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~termios.ECHO
        attributes[6][termios.VEOF] = b"\x04"
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        if size is not None:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))
        process = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave, env=env)
        yield master, process
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(slave)
        os.close(master)


def receive(master, marker, timeout_seconds=10):
    received = bytearray()
    deadline = time.monotonic() + timeout_seconds
    while marker not in received:
        timeout = deadline - time.monotonic()
        if timeout <= 0 or not select.select([master], [], [], timeout)[0]:
            raise AssertionError(f"Missing console output {marker!r}: {bytes(received)!r}")
        received.extend(os.read(master, 4096))
    return bytes(received)


def query(master, command, timeout_seconds=10):
    os.write(master, command.encode("utf-8") + b"\n")
    return receive(master, PROMPT, timeout_seconds)


def require(output, expected):
    if expected not in output:
        raise AssertionError(f"Missing {expected!r} in {output!r}")


def review_code(transcript, exact):
    if not transcript.startswith(exact):
        raise AssertionError(f"Console preview differs from CLI review: {transcript!r}")
    match = re.search(rb"Enter /approve ([0-9a-f]{16}) to approve this review\.", transcript)
    if not match:
        raise AssertionError(f"Missing explicit confirmation: {transcript!r}")
    return match.group(1).decode()


def check_clearance_console(binary, directory):
    workspace = Path(directory)
    state = workspace / "state"
    draft = workspace / "clearance"
    original = workspace / "clearance-original-state"
    replacement = workspace / "clearance-replacement-state"
    draft_bytes = draft.read_bytes()
    args = [binary, "director", "console", "--plain", state]

    def exact_review(name):
        return (workspace / name).read_bytes().replace(b"\n", b"\r\n")

    expected = exact_review("clearance-review")

    def preview(master):
        return review_code(query(master, f"/clearance {draft}"), expected)

    def run(*args):
        return subprocess.check_output([binary, *args], timeout=12)

    before = run("log", state)
    with terminal(args) as (master, process):
        receive(master, PROMPT)
        stale = preview(master)
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0

    with terminal(args) as (master, process):
        receive(master, PROMPT)
        assert query(master, "/clearance-request 1") == exact_review("request") + PROMPT
        require(query(master, f"/approve {stale}"), b"No pending review")

        code = preview(master)
        assignment_draft = workspace / "assignment-804"
        assignment = review_code(
            query(master, f"/assign {assignment_draft}"), exact_review("review-804")
        )
        require(query(master, f"/approve {code}"), b"Confirmation does not match")
        require(query(master, f"/approve {assignment}"), b"No pending review")
        assignment = review_code(
            query(master, f"/assign {assignment_draft}"), exact_review("review-804")
        )
        code = preview(master)
        require(query(master, f"/approve {assignment}"), b"Confirmation does not match")
        require(query(master, f"/approve {code}"), b"No pending review")

        code = preview(master)
        draft.write_bytes(draft_bytes + b"\n")
        try:
            assert run("clearance", "preview", state, draft).replace(b"\n", b"\r\n") == expected
            require(query(master, f"/approve {code}"), b"Clearance draft changed")
        finally:
            draft.write_bytes(draft_bytes)
        require(query(master, f"/approve {code}"), b"No pending review")

        code = preview(master)
        state.rename(original)
        try:
            run("init", state)
            require(query(master, "/clearance-request 1"), b"Director identity changed")
            require(query(master, f"/approve {code}"), b"Director identity changed")
            assert run("log", state) == b""
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert run("log", state) == before

        code = preview(master)
        require(query(master, f"/approve {code}"), b"Approved synthetic Clearance 1.")
        require(query(master, f"/approve {code}"), b"No pending review")
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    print("Director console approved one exact Clearance and denied stale, crossed and changed reviews.")


def check_bad_state(binary, state, expected):
    args = [binary, "director", "console", "--plain", state]
    with terminal(args) as (master, process):
        output = receive(master, b"\r\n")
        require(output, expected)
        if process.wait(timeout=5) == 0 or b"Director console" in output:
            raise AssertionError("The console opened without a valid Director identity")


def check_mission_terminal(binary, state, program):
    revision = "3"
    note = "Synthetic marker\r\t\u202eend\n".encode()
    expected = b"Synthetic marker\\r\\t\\u{202e}end\r\n"
    subprocess.run(
        [binary, "mission", "record", state, program, "2"],
        input=note, check=True, capture_output=True, timeout=5,
    )
    show = [binary, "mission", "show", state, program, revision]
    assert subprocess.check_output(show, timeout=5) == note
    with terminal(show) as (master, process):
        assert receive(master, b"end\r\n") == expected
        assert process.wait(timeout=5) == 0
    with terminal([binary, "director", "console", "--plain", state]) as (master, process):
        receive(master, PROMPT)
        assert query(master, f"/mission {program}") == (
            f"Private mission | {program}\r\n".encode() + expected + PROMPT
        )
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    print("Director mission display escaped terminal controls and preserved exact redirected bytes.")


def check_console(binary, state, copied, program, execution):
    args = [binary, "director", "console", "--plain", state]
    piped = subprocess.run(args, input=b"/programs\n", capture_output=True, timeout=5)
    require(piped.stderr, b"requires terminal input and output")
    if piped.returncode == 0 or piped.stdout:
        raise AssertionError("Scripted input opened the Director console")
    banner = subprocess.check_output([binary], stdin=subprocess.DEVNULL, timeout=5)
    require(banner, b"Protected operation disabled")

    empty = Path(state).with_name("uninitialized-console")
    empty.mkdir(mode=0o700)
    check_bad_state(binary, empty, b"has not been initialized")
    check_bad_state(binary, copied, b"does not match the local account, state directory, or fingerprint")

    with terminal(args) as (master, process):
        require(receive(master, PROMPT), b"Private synthetic state. Protected operation disabled.")
        catalog = query(master, "/programs")
        require(catalog, f"Program {program}".encode())
        for cell in (b"Clamp", b"Invert", b"Severity"):
            require(catalog, b"  Cell " + cell)
        private_note = b"Private managed synthetic acceptance canary."
        mission = query(master, f"/mission {program}")
        require(mission, private_note)
        status = query(master, f"/status {execution}")
        require(status, f"Execution {execution} | Assignment 804 |".encode())
        log = query(master, f"/log {execution}")
        require(log, b'"id":"archive-proposal:1:submitted"')
        require(log, f'"id":"artifact:{execution}:published"'.encode())
        if any(private_note in view for view in (catalog, status, log)) or b'"kind":"assembly"' in log:
            raise AssertionError("A narrow console view disclosed data from another view")
        require(query(master, f"/stop {execution}"), b"managed execution already has a terminal outcome")
        require(query(master, f"/status {execution}"), b"Assignment 804")
        os.write(master, b"/quit\n")
        if process.wait(timeout=5) != 0:
            raise AssertionError("Console could not quit cleanly")

    with terminal(args) as (master, process):
        receive(master, PROMPT)
        os.write(master, b"\x04")
        if process.wait(timeout=5) != 0:
            raise AssertionError("Console could not exit on terminal EOF")
    print("Director console passed native terminal input, scoped reads, identity and exit checks.")


def check_assignment_console(binary, parent):
    state = Path(parent).with_name("console-assignment-state")
    original = state.with_name("console-original-state")
    replacement = state.with_name("console-replacement-state")
    draft = state.with_name("console assignment draft.json")
    program, cell, assignment = "Console synthetic Program", "Input", 839
    draft_bytes = json.dumps({
        "assignment": assignment,
        "program": program,
        "cell": cell,
        "file": "clamp.rs",
        "revision": 61,
        "brief": "Produce the reviewed synthetic console clamp fixture.",
        "component_check": "clamp-const-v1",
        "replace_output": True,
    }).encode()
    draft.write_bytes(draft_bytes)

    def run(*args):
        return subprocess.check_output([binary, *args], timeout=12)

    def init_state():
        run("init", state)
        run("program", "create", state, program)
        run("cell", "create", state, program, cell)

    init_state()
    args = [binary, "director", "console", "--plain", state]
    cli_preview = run("assign", "preview", state, draft).replace(b"\n", b"\r\n")

    def preview(master):
        return review_code(query(master, f"/assign {draft}"), cli_preview)

    def launch(master):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            transcript = query(master, f"/commission {assignment}", timeout_seconds=5)
            if b"A Commission is already running" in transcript:
                time.sleep(0.02)
                continue
            require(transcript, f"Started background Commission for Assignment {assignment}.".encode())
            return
        raise AssertionError("Previous commission supervisor did not exit")

    def wait_for_job(master, phases):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            transcript = query(master, "/job", timeout_seconds=5)
            match = re.search(rb"Execution ([1-9][0-9]*) \| Assignment 839 \| ([^\r\n]+)", transcript)
            if match:
                phase = match.group(2)
                if phase in phases:
                    return match.group(1).decode()
                if phase in (b"completed", b"stopped", b"failed", b"expired"):
                    raise AssertionError(f"Unexpected terminal job phase: {transcript!r}")
            else:
                require(transcript, b"Assignment 839 | starting")
            time.sleep(0.01)
        raise AssertionError(f"Console job did not reach {phases!r}")

    with terminal(args) as (master, process):
        receive(master, PROMPT)
        old_session_code = preview(master)
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0

    with terminal(args) as (master, process):
        receive(master, PROMPT)
        require(query(master, f"/commission {assignment}"), b"No approved Assignment awaiting launch")
        require(query(master, f"/approve {old_session_code}"), b"No pending review")
        code = preview(master)
        assert code != old_session_code
        require(query(master, f"/approve {old_session_code}"), b"Confirmation does not match")
        code = preview(master)
        newer_code = preview(master)
        assert code != newer_code
        require(query(master, f"/approve {code}"), b"Confirmation does not match")
        require(query(master, f"/approve {newer_code}"), b"No pending review")

        code = preview(master)
        draft.write_bytes(draft_bytes + b"\n")
        try:
            assert run("assign", "preview", state, draft).replace(b"\n", b"\r\n") == cli_preview
            require(query(master, f"/approve {code}"), b"Assignment draft changed")
        finally:
            draft.write_bytes(draft_bytes)
        require(query(master, f"/approve {code}"), b"No pending review")

        code = preview(master)
        state.rename(original)
        try:
            init_state()
            require(query(master, f"/approve {code}"), b"Director identity changed")
            assert f"Assignment {assignment}".encode() not in run("program", "list", state)
        finally:
            state.rename(replacement)
            original.rename(state)
        assert f"Assignment {assignment}".encode() not in run("program", "list", state)

        code = preview(master)
        require(query(master, f"/approve {code}"), f"Approved synthetic Assignment {assignment}.".encode())
        require(query(master, f"/approve {code}"), b"No pending review")
        assert run("log", state) == b""
        state.rename(original)
        replacement.rename(state)
        try:
            require(query(master, f"/commission {assignment}"), b"Director identity changed")
        finally:
            state.rename(replacement)
            original.rename(state)
        require(query(master, f"/commission {assignment}"), b"No approved Assignment awaiting launch")
        assert run("log", state) == b""

        code = preview(master)
        require(query(master, f"/approve {code}"), f"Approved synthetic Assignment {assignment}.".encode())
        launch(master)
        require(query(master, "/programs", timeout_seconds=2), f"Program {program}".encode())
        execution = wait_for_job(master, (b"completed",))
        require(query(master, f"/status {execution}"), b"Assignment 839 | completed")
        audit = run("log", state, "--execution", execution)
        require(audit, f'"id":"artifact:{execution}:published"'.encode())
        require(audit, f'"id":"component-check:{execution}:passed"'.encode())
        require(audit, b'"revision":61')
        require(query(master, f"/commission {assignment}"), b"No approved Assignment awaiting launch")
        assert audit == run("log", state)
        state.rename(original)
        replacement.rename(state)
        try:
            require(query(master, f"/stop {execution}"), b"Director identity changed")
            assert run("log", state) == b""
        finally:
            state.rename(replacement)
            original.rename(state)
        assert audit == run("log", state, "--execution", execution)

        code = preview(master)
        require(query(master, f"/approve {code}"), f"Approved synthetic Assignment {assignment}.".encode())
        launch(master)
        stopped = wait_for_job(master, (b"awaiting capsule acknowledgement", b"running"))
        assert stopped != execution
        require(query(master, f"/status {stopped}", timeout_seconds=2), f"Execution {stopped} | Assignment {assignment} |".encode())
        require(query(master, f"/stop {stopped}", timeout_seconds=2), f"Stop requested for managed execution {stopped}.".encode())
        assert wait_for_job(master, (b"stopped",)) == stopped
        stopped_log = run("log", state, "--execution", stopped)
        require(stopped_log, f'"id":"managed:{stopped}:stopped"'.encode())
        require(stopped_log, f'"id":"revocation:{stopped}:recorded"'.encode())
        if b'"kind":"artifact"' in stopped_log or b'"kind":"component-check"' in stopped_log:
            raise AssertionError("Stopped commission recorded a component pass or published an artifact")
        assert audit == run("log", state, "--execution", execution)
        require(run("recover", state), b"Worker scratch: removed 0, active 0, unrecognized 0.")

        code = preview(master)
        require(query(master, f"/approve {code}"), f"Approved synthetic Assignment {assignment}.".encode())
        launch(master)
        detached = wait_for_job(master, (b"awaiting capsule acknowledgement", b"running"))
        assert detached not in (execution, stopped)
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status = run("status", state, detached)
        if b" | completed" in status:
            completed = run("log", state, "--execution", detached)
            require(completed, f'"id":"component-check:{detached}:passed"'.encode())
            require(completed, f'"id":"artifact:{detached}:published"'.encode())
            break
        if b" | failed" in status or b" | stopped" in status or b" | expired" in status:
            raise AssertionError(f"Commission supervisor did not complete after console exit: {status!r}")
        time.sleep(0.02)
    else:
        raise AssertionError("Commission supervisor did not finish after console exit")
    require(run("recover", state), b"Worker scratch: removed 0, active 0, unrecognized 0.")
    print("Director console stayed responsive, stopped one exact execution and preserved another through console exit.")


def request(entry, path, headers=None, method="GET", body=None):
    connection = HTTPConnection(entry.hostname, entry.port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def check_denied(reply):
    status, headers, body = reply
    if status != 403 or body != b"Archive access denied" or headers.get("Set-Cookie"):
        raise AssertionError("Archive did not return its uniform access denial")


def archive_session(master):
    output = receive(master, b"Press Ctrl+C to close.\r\n")
    entry = urlsplit(next(line.decode() for line in output.splitlines() if line.startswith(b"http://")))
    assert entry.hostname == "127.0.0.1"
    check_denied(request(entry, entry.path, {"Origin": "http://example.test"}))
    status, headers, _ = request(entry, entry.path)
    assert status == 303
    return entry, headers["Location"], {"Cookie": headers["Set-Cookie"].split(";", 1)[0]}


def acceptance_form(page):
    match = re.search(
        rb'<form method="post" action="(/archive/[0-9a-f]+/proposal/[0-9]+/accept)">'
        rb'<input type="hidden" name="confirmation" value="([0-9a-f]{64})">',
        page,
    )
    assert match, page
    return match.group(1).decode(), b"confirmation=" + match.group(2)


def submit_archive(entry, target, cookie, body, **overrides):
    headers = {
        **cookie,
        "Origin": f"{entry.scheme}://{entry.netloc}",
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/x-www-form-urlencoded",
        **overrides,
    }
    return request(entry, target, headers, method="POST", body=body)


def browser_events(page):
    return [
        json.loads(unescape(row.decode()))
        for row in re.findall(rb'<pre class="audit-event">(.*?)</pre>', page, re.DOTALL)
    ]


def browser_status(page):
    match = re.search(rb'<pre id="execution-status">(.*?)</pre>', page, re.DOTALL)
    assert match
    return unescape(match[1].decode()).encode()


def check_console_program_resources(binary, state):
    state = Path(state)
    chosen = "Console Resource Synthetic"
    other = "Unrelated Resource Synthetic"
    original = state.with_name("console-resources-original")
    replacement = state.with_name("console-resources-replacement")

    def run(*args):
        return subprocess.check_output([binary, *args], timeout=12)

    run("init", state)
    for program in (chosen, other):
        run("program", "create", state, program)
    for operation, limit in (
        ("worker-limit", "2"),
        ("memory-limit", "768"),
        ("inference-request-limit", "3"),
        ("inference-token-limit", "64"),
        ("inference-cost-limit", "50"),
    ):
        run("program", operation, state, chosen, limit)
    run("program", "memory-limit", state, other, "1536")
    before = {entry.name: entry.read_bytes() for entry in state.iterdir()}
    expected = run("program", "resources", state, chosen)
    require(expected, b"Configured guest RAM reserved 0 MiB | limit 768 MiB")
    require(expected, b"Lifetime inference requests reserved 0 | limit 3")
    require(expected, b"limit 64 tokens")
    require(expected, b"limit 50 micro-USD")
    assert other.encode() not in expected

    with terminal([binary, "director", "console", "--plain", state]) as (master, process):
        require(receive(master, PROMPT), b"/program-resources PROGRAM")
        view = query(master, f"/program-resources {chosen}")
        assert view == expected.replace(b"\n", b"\r\n") + PROMPT, view
        missing = query(master, "/program-resources Unknown Program")
        require(missing, b"synthetic Program does not exist")
        assert b"Configured guest RAM" not in missing
        invalid = query(master, "/program-resources ../crossed")
        require(invalid, b"invalid synthetic Program or Cell name")
        assert b"Configured guest RAM" not in invalid
        assert {entry.name: entry.read_bytes() for entry in state.iterdir()} == before

        state.rename(original)
        try:
            run("init", state)
            denied = query(master, f"/program-resources {chosen}")
            require(denied, b"Director identity changed. Reopen the console.")
            assert b"Configured guest RAM" not in denied
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert {entry.name: entry.read_bytes() for entry in state.iterdir()} == before
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    print("Director console matched the exact selected Program resource projection, denied identity replacement and wrote no state.")
    check_browser_program_resources(binary, state, chosen, other, expected, before)


def check_browser_program_resources(binary, state, chosen, other, expected, before):
    args = [binary, "program", "browse-resources", state]
    original = state.with_name("browser-resources-original")
    replacement = state.with_name("browser-resources-replacement")
    with terminal([binary, "archive", "browse", state]) as (ordinary, _):
        entry, index, cookie = archive_session(ordinary)
        check_denied(request(entry, index + "program-resources", cookie))
    with terminal([*args, chosen]) as (first, _), terminal([*args, other]) as (second, _):
        entry, index, cookie = archive_session(first)
        other_entry, other_index, other_cookie = archive_session(second)
        path = index + "program-resources"
        check_denied(request(entry, path))
        check_denied(request(entry, path, other_cookie))
        check_denied(request(entry, path, {**cookie, "Origin": "http://example.test"}))
        check_denied(submit_archive(entry, path, cookie, b"confirmation=" + b"0" * 64))
        for route in ("operations", "proposals", "program-resources?program=Unrelated"):
            check_denied(request(entry, index + route, cookie))

        status, headers, page = request(entry, index, cookie)
        assert status == 200
        require(headers["Content-Security-Policy"].encode(), b"form-action 'none'")
        resources = re.search(rb'<pre id="program-resources">(.*?)</pre>', page, re.DOTALL)
        assert resources and unescape(resources[1].decode()).encode() == expected
        assert other.encode() not in page and b"1536" not in page
        assert request(entry, path, cookie)[2] == page
        status, _, other_page = request(other_entry, other_index, other_cookie)
        assert status == 200
        require(other_page, b"Configured guest RAM reserved 0 MiB | limit 1536 MiB")
        assert chosen.encode() not in other_page
        assert {entry.name: entry.read_bytes() for entry in state.iterdir()} == before

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            check_denied(request(entry, path, cookie))
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert {entry.name: entry.read_bytes() for entry in state.iterdir()} == before
    print("Director browser matched one staged Program resource projection and denied scope changes, crossed sessions, mutation and identity replacement.")


def check_running_status(binary, state, execution):
    with terminal([binary, "archive", "browse", state]) as (master, _):
        entry, index, cookie = archive_session(master)
        status, _, page = request(entry, index + f"execution/{execution}", cookie)
        assert status == 200
        expected = subprocess.check_output([binary, "status", state, execution], timeout=5)
        assert b" | running\n" in expected and browser_status(page) == expected
    print("Director browser observed the exact running managed execution.")


def check_browser_checkpoint(binary, state, program, execution, review_path):
    exact = Path(review_path).read_bytes()
    foreign_program = "Unrelated checkpoint browser synthetic"
    assert program != foreign_program
    subprocess.run(
        [binary, "program", "create", state, foreign_program],
        check=True,
        capture_output=True,
        timeout=12,
    )
    args = [binary, "program", "browse-resources", state, program]
    missing = "9223372036854775807"
    database = Path(state) / "disclosures.sqlite3"

    def approval_count():
        with sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True) as connection:
            assert connection.execute(
                "SELECT 1 FROM executions WHERE id = ?", (missing,)
            ).fetchone() is None
            return connection.execute(
                "SELECT COUNT(*) FROM checkpoint_approvals WHERE source_execution = ?", (execution,)
            ).fetchone()[0]

    assert approval_count() == 0
    with terminal([binary, "archive", "browse", state]) as (ordinary, _):
        entry, index, cookie = archive_session(ordinary)
        check_denied(request(entry, index + "checkpoint?execution=" + execution, cookie))

    with terminal(args) as (first, _), terminal(args) as (second, _):
        def review(master):
            entry, index, cookie = archive_session(master)
            path = index + "checkpoint?execution=" + execution
            check_denied(request(entry, path))
            status, headers, page = request(entry, path, cookie)
            assert status == 200, page
            require(headers["Content-Security-Policy"].encode(), b"form-action 'self'")
            preview = re.search(rb'<pre dir="ltr">(.*?)</pre>', page, re.DOTALL)
            assert preview and unescape(preview[1].decode()).encode() == exact
            target = index + f"checkpoint/{execution}/approve"
            match = re.search(
                rb'<form method="post" action="' + re.escape(target.encode()) + b'">'
                rb'<input type="hidden" name="confirmation" value="([0-9a-f]{64})">',
                page,
            )
            assert match
            return entry, target, cookie, b"confirmation=" + match[1]

        entry, target, cookie, code = review(first)
        _, _, other_cookie, other_code = review(second)
        check_denied(submit_archive(entry, target, other_cookie, code))
        check_denied(submit_archive(entry, target, cookie, other_code))
        check_denied(submit_archive(entry, target, cookie, code, Origin="http://example.test"))
        with terminal([*args[:-1], foreign_program]) as (foreign, _):
            foreign_entry, foreign_index, foreign_cookie = archive_session(foreign)
            status, _, page = request(foreign_entry, foreign_index + "checkpoint", foreign_cookie)
            assert status == 200, page
            require(page, b"Review a checkpoint")
            for send in (
                lambda source: request(
                    foreign_entry, foreign_index + f"checkpoint?execution={source}", foreign_cookie
                ),
                lambda source: submit_archive(
                    foreign_entry, foreign_index + f"checkpoint/{source}/approve", foreign_cookie, code
                ),
            ):
                existing_reply = send(execution)
                missing_reply = send(missing)
                check_denied(existing_reply)
                check_denied(missing_reply)
                assert existing_reply[1].items() == missing_reply[1].items()
        assert approval_count() == 0
        status, _, page = submit_archive(entry, target, cookie, code)
        assert status == 200, page
        require(page, f"Approved checkpoint {execution}".encode())
        check_denied(submit_archive(entry, target, cookie, code))
        assert approval_count() == 1

    print("Director Program browser approved the exact checkpoint and denied unscoped access, crossed sessions and replay.")
    print("Director Program browser gave identical cross-Program denials for existing and absent checkpoints and recorded no crossed approval.")


def check_operations(binary, state, execution):
    state = Path(state)
    ledger = state / "disclosures.sqlite3"
    saved = ledger.read_bytes()
    with sqlite3.connect(ledger.resolve().as_uri() + "?mode=ro", uri=True) as db:
        artifact_bytes, = db.execute(
            "SELECT contents FROM completed_artifacts JOIN artifact_objects USING(digest) WHERE execution = ?",
            (execution,),
        ).fetchone()
    original = state.with_name("operations-browser-original")
    replacement = state.with_name("operations-browser-replacement")

    def run(*args):
        return subprocess.check_output([binary, *args], timeout=10)

    all_events = [json.loads(line) for line in run("log", state).splitlines()]
    exact = [json.loads(line) for line in run("log", state, "--execution", execution).splitlines()]
    assert len(all_events) > 50 and len(exact) > 0
    published = next(event for event in exact if event["kind"] == "artifact")
    assert published["phase"] == "published"
    with terminal([binary, "archive", "browse", state]) as (master, _):
        entry, index, cookie = archive_session(master)
        operations = index + "operations"
        selected = index + f"execution/{execution}"
        artifact_path = index + f"artifact/{execution}"
        status, _, home = request(entry, index, cookie)
        assert status == 200
        require(home, f'href="{operations}"'.encode())
        for path in (operations, selected, artifact_path, index + "execution/999999"):
            check_denied(request(entry, path))
            check_denied(request(entry, path, {**cookie, "Origin": "http://example.test"}))
        check_denied(submit_archive(entry, selected, cookie, b"confirmation=" + b"0" * 64))

        path = operations
        projected = []
        while path:
            status, _, page = request(entry, path, cookie)
            assert status == 200
            events = browser_events(page)
            assert len(events) <= 50
            for event in events:
                if event["execution"] is not None:
                    require(page, f'href="{index}execution/{event["execution"]}"'.encode())
                if event["kind"] == "artifact" and event["phase"] == "published":
                    require(page, f'href="{index}artifact/{event["execution"]}"'.encode())
            projected.extend(events)
            assert len(projected) <= len(all_events)
            match = re.search(rb'<a href="([^"]+)">More events</a>', page)
            path = match[1].decode() if match else None
        assert projected == all_events

        status, headers, page = request(entry, selected, cookie)
        assert status == 200
        assert browser_status(page) == run("status", state, execution)
        assert b" | completed\n" in browser_status(page)
        assert browser_events(page) == exact
        require(page, f'href="{artifact_path}"'.encode())
        require(page, b"&quot;execution&quot;")
        require(headers["Content-Security-Policy"].encode(), b"form-action 'none'")
        assert b"<form" not in page and b"<script" not in page
        assert request(entry, index + "execution/999999", cookie)[0] == 404
        assert request(entry, operations + "/after/1", cookie)[0] == 404

        check_denied(submit_archive(entry, artifact_path, cookie, b"confirmation=" + b"0" * 64))
        with terminal([binary, "archive", "browse", state]) as (other_master, _):
            _, _, other_cookie = archive_session(other_master)
            check_denied(request(entry, artifact_path, other_cookie))
        for unavailable in (index + "artifact/9223372036854775807", index + f"artifact/0{execution}"):
            status, _, page = request(entry, unavailable, cookie)
            assert status == 404 and page == b"Artifact unavailable"

        status, headers, page = request(entry, artifact_path, cookie)
        assert status == 200
        require(headers["Content-Security-Policy"].encode(), b"form-action 'none'")
        require(page, f"Assignment {published['assignment']}".encode())
        provenance = re.search(rb'<pre id="artifact-provenance">(.*?)</pre>', page, re.DOTALL)
        contents = re.search(
            rb'<pre id="artifact-content" data-encoding="text"><code>(.*?)</code></pre>', page, re.DOTALL
        )
        assert provenance and json.loads(unescape(provenance[1].decode())) == published["artifact"]
        assert contents and unescape(contents[1].decode()).encode() == artifact_bytes
        assert b"<form" not in page and b"<script" not in page
        assert ledger.read_bytes() == saved

        state.rename(original)
        try:
            run("init", state)
            check_denied(request(entry, operations, cookie))
            check_denied(request(entry, selected, cookie))
            check_denied(request(entry, artifact_path, cookie))
            assert run("log", state) == b""
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert ledger.read_bytes() == saved
    print("Director browser paginated the exact read-only Operations Log and denied crossed origin, mutation and identity replacement.")
    print("Director browser showed the exact read-only published artifact and denied forged selectors, mutations, crossed sessions and identity replacement.")


def check_clearance_browser(binary, directory):
    workspace = Path(directory)
    state = workspace / "state"
    draft = workspace / "clearance"
    before = draft.read_bytes()
    exact = (workspace / "clearance-review").read_text()
    original = workspace / "clearance-browser-original"
    replacement = workspace / "clearance-browser-replacement"
    args = [binary, "clearance", "browse", state, draft]

    def approval_count():
        ledger = (state / "disclosures.sqlite3").as_uri()
        with sqlite3.connect(ledger + "?mode=ro", uri=True, timeout=5) as db:
            return db.execute("SELECT count(*) FROM director_release_reviews").fetchone()[0]

    def review(entry, index, cookie):
        status, headers, page = request(entry, index + "clearance", cookie)
        assert status == 200
        require(headers["Content-Security-Policy"].encode(), b"form-action 'self'")
        require(page, b"&lt;script&gt;")
        assert b"<script>" not in page
        preview = re.search(rb'<pre dir="ltr">(.*?)</pre>', page, re.DOTALL)
        assert preview and unescape(preview[1].decode()) == exact
        form = re.search(
            rb'<form method="post" action="(/archive/[0-9a-f]+/clearance/approve)">'
            rb'<input type="hidden" name="confirmation" value="([0-9a-f]{64})">',
            page,
        )
        assert form
        return form[1].decode(), b"confirmation=" + form[2]

    assert approval_count() == 0
    with terminal([binary, "archive", "browse", state]) as (ordinary, _):
        entry, index, cookie = archive_session(ordinary)
        check_denied(request(entry, index + "clearance", cookie))
    with terminal(args) as (first, _), terminal(args) as (second, _):
        entry, index, cookie = archive_session(first)
        other, other_index, other_cookie = archive_session(second)
        status, _, index_page = request(entry, index, cookie)
        assert status == 200
        require(index_page, f'href="{index}clearance"'.encode())
        target, code = review(entry, index, cookie)
        _, other_code = review(other, other_index, other_cookie)
        check_denied(request(entry, index + "clearance"))
        check_denied(request(entry, target, cookie))
        check_denied(submit_archive(entry, target, other_cookie, code))
        check_denied(submit_archive(entry, target, cookie, other_code))
        check_denied(submit_archive(entry, target, cookie, code, Origin="http://example.test"))
        check_denied(submit_archive(entry, target, cookie, code,
                                    **{"Sec-Fetch-Site": "cross-site"}))
        assert approval_count() == 0

        old = code
        target, code = review(entry, index, cookie)
        assert code != old
        check_denied(submit_archive(entry, target, cookie, old))
        draft.write_bytes(before + b"\n")
        try:
            status, _, _ = submit_archive(entry, target, cookie, code)
            assert status == 409
            assert approval_count() == 0
        finally:
            draft.write_bytes(before)
        check_denied(submit_archive(entry, target, cookie, code))

        target, code = review(entry, index, cookie)
        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            status, _, _ = submit_archive(entry, target, cookie, code)
            assert status == 409
            check_denied(request(entry, index + "clearance", cookie))
            assert subprocess.check_output([binary, "log", state], timeout=12) == b""
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        check_denied(submit_archive(entry, target, cookie, code))
        assert approval_count() == 0

        target, code = review(entry, index, cookie)
        status, _, approved = submit_archive(entry, target, cookie, code)
        assert status == 200
        require(approved, b"Approved synthetic Clearance 1.")
        check_denied(submit_archive(entry, target, cookie, code))
        assert approval_count() == 1
    print("Director browser approved one exact Clearance and denied crossed sessions, origin, changed draft, identity replacement and replay.")


def assembly_records(state):
    ledger = (state / "disclosures.sqlite3").resolve().as_uri()
    with sqlite3.connect(ledger + "?mode=ro", uri=True, timeout=5) as db:
        approvals = db.execute("SELECT manifest FROM assembly_approvals ORDER BY manifest")
        runs = db.execute("SELECT count(*) FROM assembly_runs").fetchone()[0]
        return [row[0] for row in approvals], runs


def check_assembly_browser(binary, state, review_path, *executions):
    state = Path(state)
    exact = Path(review_path).read_bytes()
    original = state.with_name("assembly-browser-original")
    replacement = state.with_name("assembly-browser-replacement")
    args = [binary, "integrate", "browse", state, *executions]

    def review(entry, index, cookie):
        status, headers, page = request(entry, index + "assembly", cookie)
        assert status == 200, page
        require(headers["Content-Security-Policy"].encode(), b"form-action 'self'")
        preview = re.search(rb'<pre id="assembly-manifest" dir="ltr">(.*?)</pre>', page, re.DOTALL)
        assert preview and unescape(preview[1].decode()).encode() == exact
        form = re.search(
            rb'<form method="post" action="(/archive/[0-9a-f]+/assembly/approve)">'
            rb'<input type="hidden" name="confirmation" value="([0-9a-f]{64})">',
            page,
        )
        assert form
        return form[1].decode(), b"confirmation=" + form[2]

    before, runs = assembly_records(state)
    assert exact not in before
    with terminal([binary, "archive", "browse", state]) as (ordinary, _):
        entry, index, cookie = archive_session(ordinary)
        check_denied(request(entry, index + "assembly", cookie))
    with terminal(args) as (first, _), terminal(args) as (second, _):
        entry, index, cookie = archive_session(first)
        other, other_index, other_cookie = archive_session(second)
        status, _, index_page = request(entry, index, cookie)
        assert status == 200
        require(index_page, f'href="{index}assembly"'.encode())
        target, code = review(entry, index, cookie)
        _, other_code = review(other, other_index, other_cookie)
        check_denied(request(entry, index + "assembly"))
        check_denied(request(entry, target, cookie))
        check_denied(submit_archive(entry, target, other_cookie, code))
        check_denied(submit_archive(entry, target, cookie, other_code))
        check_denied(submit_archive(entry, target, cookie, code, Origin="http://example.test"))
        check_denied(submit_archive(entry, target, cookie, code,
                                    **{"Sec-Fetch-Site": "cross-site"}))
        assert assembly_records(state) == (before, runs)

        old = code
        target, code = review(entry, index, cookie)
        assert code != old
        check_denied(submit_archive(entry, target, cookie, old))

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            status, _, _ = submit_archive(entry, target, cookie, code)
            assert status == 409
            check_denied(request(entry, index + "assembly", cookie))
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        check_denied(submit_archive(entry, target, cookie, code))
        assert assembly_records(state) == (before, runs)

        target, code = review(entry, index, cookie)
        status, _, approved = submit_archive(entry, target, cookie, code)
        assert status == 200
        require(approved, b"Assembly approved")
        check_denied(submit_archive(entry, target, cookie, code))
        assert assembly_records(state) == (sorted([*before, exact]), runs)
    print("Director browser approved the exact Assembly manifest, denied crossed sessions, origin, identity replacement and replay, and started no VM.")


def check_assembly_console_approval(binary, state, *executions):
    state = Path(state)
    original = state.with_name("assembly-console-approval-original")
    replacement = state.with_name("assembly-console-approval-replacement")
    exact = subprocess.check_output([binary, "integrate", "preview", state, *executions], timeout=30)
    expected = exact.replace(b"\n", b"\r\n")
    before, runs = assembly_records(state)
    assert exact not in before
    args = [binary, "director", "console", "--plain", state]
    command = "/assembly " + " ".join(executions)

    def preview(master):
        return review_code(query(master, command, timeout_seconds=30), expected)

    def approve(master, code):
        return query(master, f"/approve {code}", timeout_seconds=30)

    with terminal(args) as (first, first_process), terminal(args) as (second, second_process):
        require(receive(first, PROMPT), b"/assembly CLAMP_EXEC INVERT_EXEC SEVERITY_EXEC")
        receive(second, PROMPT)
        old = preview(first)
        current = preview(first)
        assert old != current
        require(approve(first, old), b"Confirmation does not match.")
        require(approve(first, current), b"No pending review")

        other = preview(second)
        current = preview(first)
        assert other != current
        require(approve(first, other), b"Confirmation does not match.")
        require(approve(first, current), b"No pending review")
        assert assembly_records(state) == (before, runs)

        code = preview(first)
        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            require(approve(first, code), b"Director identity changed.")
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        require(approve(first, code), b"No pending review")
        assert assembly_records(state) == (before, runs)

        code = preview(first)
        require(approve(first, code), b"Approved the exact Director Assembly manifest.")
        require(approve(first, code), b"No pending review")
        require(query(first, "/commission 1"), b"No approved Assignment awaiting launch")
        assert assembly_records(state) == (sorted([*before, exact]), runs)
        for master, process in ((first, first_process), (second, second_process)):
            os.write(master, b"/quit\n")
            assert process.wait(timeout=5) == 0
    print("Director console approved the exact Assembly manifest, denied stale and crossed confirmations and identity replacement, and started no VM.")


def check_assembly_console_run(binary, state, review_path, *executions):
    exact = Path(review_path).read_bytes().replace(b"\n", b"\r\n")
    with terminal([binary, "director", "console", "--plain", state]) as (master, process):
        receive(master, PROMPT)
        require(query(master, "/integrate"), b"No approved Assembly awaiting launch in this console.")
        code = review_code(query(master, "/assembly " + " ".join(executions), 30), exact)
        require(query(master, f"/approve {code}", 30), b"Approved the exact Director Assembly manifest.")
        result = query(master, "/integrate", 180)
        run = re.search(rb"Recorded Director Assembly run ([1-9][0-9]*)\.", result)
        if not run:
            raise AssertionError(f"Console did not record the exact Assembly run: {result!r}")
        require(result, b"Completed Director Assembly run " + run[1] + b".")
        header = b"Assembly " + run[1] + b" | compile | compiled and tested\r\n"
        assert query(master, "/assembly-result") == header + exact + PROMPT
        require(query(master, "/integrate"), b"No approved Assembly awaiting launch in this console.")
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    sys.stdout.buffer.write(result.removesuffix(PROMPT).replace(b"\r\n", b"\n"))


def check_assembly_feedback_console(binary, state, draft, review_file):
    state = Path(state)
    draft = Path(draft)
    exact_draft = draft.read_bytes()
    expected = Path(review_file).read_bytes().replace(b"\n", b"\r\n")
    selection = json.loads(exact_draft)
    original = state.with_name("assembly-feedback-console-original")
    replacement = state.with_name("assembly-feedback-console-replacement")
    args = [binary, "director", "console", "--plain", state]
    database = state / "disclosures.sqlite3"

    def records():
        with sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True) as connection:
            approvals = connection.execute(
                "SELECT run, source_execution, recipient_assignment, expires_at "
                "FROM director_assembly_feedback ORDER BY id"
            ).fetchall()
            sends = connection.execute(
                "SELECT approval, execution, acknowledged_at FROM director_assembly_feedback_sends ORDER BY approval"
            ).fetchall()
            started = connection.execute("SELECT count(*) FROM executions").fetchone()
        return approvals, sends, started

    def preview(master):
        return review_code(query(master, f"/assembly-feedback {draft}"), expected)

    def approve(master, code):
        return query(master, f"/approve {code}")

    before = database.read_bytes()
    approvals, sends, started = records()
    with terminal(args) as (first, first_process), terminal(args) as (second, second_process):
        require(receive(first, PROMPT), b"/assembly-feedback DRAFT")
        receive(second, PROMPT)
        superseded = preview(first)
        current = preview(first)
        assert superseded != current
        require(approve(first, superseded), b"Confirmation does not match.")
        require(approve(first, current), b"No pending review")
        crossed = preview(second)
        current = preview(first)
        assert crossed != current
        require(approve(first, crossed), b"Confirmation does not match.")
        require(approve(first, current), b"No pending review")

        code = preview(first)
        try:
            # Identical parsed values still require the exact reviewed draft bytes.
            draft.write_bytes(exact_draft + b"\n")
            require(approve(first, code), b"Assembly feedback draft changed.")
        finally:
            draft.write_bytes(exact_draft)
        require(approve(first, code), b"No pending review")

        code = preview(first)
        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            require(approve(first, code), b"Director identity changed.")
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        require(approve(first, code), b"No pending review")
        assert database.read_bytes() == before

        code = preview(first)
        require(
            approve(first, code),
            f"Approved one feedback disclosure from Assembly {selection['run']} "
            f"to Assignment {selection['recipient_assignment']}.".encode(),
        )
        require(approve(first, code), b"No pending review")
        require(query(first, f"/commission {selection['recipient_assignment']}"), b"No approved Assignment awaiting launch")
        assert records() == (
            approvals + [tuple(selection[key] for key in ("run", "source_execution", "recipient_assignment", "expires_at"))],
            sends,
            started,
        )
        for master, process in ((first, first_process), (second, second_process)):
            os.write(master, b"/quit\n")
            assert process.wait(timeout=5) == 0
    print("Director console approved exact Assembly feedback, denied stale or crossed reviews, and started no delivery.")


def check_assembly_result(binary, state, run, review_path):
    state = Path(state)
    exact = Path(review_path).read_bytes()
    database = state / "disclosures.sqlite3"
    original = state.with_name("assembly-result-original")
    replacement = state.with_name("assembly-result-replacement")
    before = database.read_bytes()
    args = [binary, "archive", "browse", state]
    with terminal(args) as (first, _), terminal(args) as (second, _):
        entry, index, cookie = archive_session(first)
        _, _, other_cookie = archive_session(second)
        path = index + "assembly/run/" + run
        operations_path = index + "operations"
        link = f'href="{path}"'.encode()
        seen = set()
        while True:
            assert operations_path not in seen
            seen.add(operations_path)
            status, _, operations = request(entry, operations_path, cookie)
            assert status == 200
            if link in operations:
                break
            more = re.search(rb'<a href="([^"]+)">More events</a>', operations)
            assert more, f"Assembly {run} was not linked from the Operations Log"
            operations_path = more[1].decode()
            assert operations_path.startswith(index + "operations/after/")
        check_denied(request(entry, path))
        check_denied(request(entry, path, other_cookie))
        check_denied(request(entry, path, {**cookie, "Origin": "http://example.test"}))
        check_denied(submit_archive(entry, path, cookie, b"confirmation=" + b"0" * 64))
        missing = request(entry, index + "assembly/run/9223372036854775807", cookie)
        assert missing[0] == 404 and missing[2] == b"Assembly result unavailable"

        status, headers, page = request(entry, path, cookie)
        assert status == 200
        require(headers["Content-Security-Policy"].encode(), b"form-action 'none'")
        require(page, f'<p id="assembly-outcome">Assembly {run} | compile | compiled and tested</p>'.encode())
        projection = re.search(rb'<pre id="assembly-manifest" dir="ltr">(.*?)</pre>', page, re.DOTALL)
        assert projection and unescape(projection[1].decode()).encode() == exact

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            check_denied(request(entry, path, cookie))
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert database.read_bytes() == before
    print("Director browser showed the exact read-only Assembly result and denied crossed sessions, mutation and identity replacement.")


def check_assembly_console_result(binary, state, run, review_path):
    state = Path(state)
    review = Path(review_path).read_bytes()
    header = f"Assembly {run} | compile | compiled and tested\n".encode()
    expected = (header + review).replace(b"\n", b"\r\n")
    original = state.with_name("assembly-console-result-original")
    replacement = state.with_name("assembly-console-result-replacement")
    database = state / "disclosures.sqlite3"
    before = database.read_bytes()

    with terminal([binary, "director", "console", "--plain", state]) as (master, process):
        require(receive(master, PROMPT), b"/assembly-result [RUN]")
        transcript = query(master, f"/assembly-result {run}")
        assert transcript == expected + PROMPT, transcript
        unknown = query(master, "/assembly-result 9223372036854775807")
        require(unknown, b"Assembly result unavailable.")
        assert b"AREA51 Director Assembly review" not in unknown
        malformed = query(master, "/assembly-result 0")
        require(malformed, b"invalid managed execution ID")
        assert b"AREA51 Director Assembly review" not in malformed

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            denied = query(master, f"/assembly-result {run}")
            require(denied, b"Director identity changed. Reopen the console.")
            assert b"AREA51 Director Assembly review" not in denied
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert database.read_bytes() == before
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    print("Director console showed the exact read-only Assembly result and denied missing runs and identity replacement.")


def check_assembly_failure_diagnostics(binary, state, run, review_path, canary):
    state = Path(state)
    exact = Path(review_path).read_bytes()
    canary = canary.encode()
    database = state / "disclosures.sqlite3"
    original = state.with_name("assembly-diagnostic-original")
    replacement = state.with_name("assembly-diagnostic-replacement")
    before = database.read_bytes()
    browser = [binary, "archive", "browse", state]

    with ExitStack() as sessions:
        first, _ = sessions.enter_context(terminal(browser))
        second, _ = sessions.enter_context(terminal(browser))
        console, process = sessions.enter_context(terminal([binary, "director", "console", "--plain", state]))
        require(receive(console, PROMPT), b"/assembly-result [RUN]")
        entry, index, cookie = archive_session(first)
        _, _, other_cookie = archive_session(second)
        path = index + "assembly/run/" + run

        check_denied(request(entry, path))
        check_denied(request(entry, path, other_cookie))
        check_denied(request(entry, path, {**cookie, "Origin": "http://example.test"}))
        check_denied(submit_archive(entry, path, cookie, b"confirmation=" + b"0" * 64))
        status, headers, page = request(entry, path, cookie)
        assert status == 200
        require(headers["Content-Security-Policy"].encode(), b"form-action 'none'")
        require(page, f"Assembly {run} | compile | failed".encode())
        manifest = re.search(rb'<pre id="assembly-manifest" dir="ltr">(.*?)</pre>', page, re.DOTALL)
        assert manifest and unescape(manifest[1].decode()).encode() == exact
        diagnostic = re.search(rb'<pre id="assembly-diagnostic" dir="ltr">(.*?)</pre>', page, re.DOTALL)
        assert diagnostic
        require(diagnostic[1], canary)
        assert b"\x1b" not in diagnostic[1]
        assert request(entry, index + "assembly/run/9223372036854775807", cookie)[0] == 404

        transcript = query(console, f"/assembly-result {run}")
        assert transcript.startswith(f"Assembly {run} | compile | failed\r\n".encode() + exact.replace(b"\n", b"\r\n"))
        require(transcript, b"Guest compiler diagnostic\r\n")
        require(transcript, canary)
        unknown = query(console, "/assembly-result 9223372036854775807")
        require(unknown, b"Assembly result unavailable.")
        assert canary not in unknown

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            check_denied(request(entry, path, cookie))
            denied = query(console, f"/assembly-result {run}")
            require(denied, b"Director identity changed. Reopen the console.")
            assert canary not in denied
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert database.read_bytes() == before
        os.write(console, b"/quit\n")
        assert process.wait(timeout=5) == 0
    print("Director Assembly diagnostic remained available only on the exact authenticated failed result.")


def check_account_status(binary, state, directory):
    state = Path(state)
    profiles = Path(directory)
    profiles.mkdir(mode=0o700)
    unrelated = profiles / "profile-unrelated-synthetic.json"
    unrelated.write_bytes(b"invalid unrelated synthetic profile metadata")
    unrelated.chmod(0o600)
    selected = "account-probe"
    expected = subprocess.check_output([binary, "auth", "status", profiles, selected], timeout=12)
    assert expected == b"Director profile account-probe: enrollment required.\n"
    database = state / "disclosures.sqlite3"
    ledger_before = database.read_bytes()
    original = state.with_name("account-status-original")
    replacement = state.with_name("account-status-replacement")
    profile = profiles / f"profile-{selected}.json"
    args = [binary, "auth", "browse", state, profiles, selected]

    with terminal([binary, "archive", "browse", state]) as (ordinary, _):
        entry, index, cookie = archive_session(ordinary)
        check_denied(request(entry, index + "account-status", cookie))
        for route in ("", "operations", "proposals"):
            assert request(entry, index + route, cookie)[0] == 200
    with ExitStack() as sessions:
        first, _ = sessions.enter_context(terminal(args))
        entry, index, cookie = archive_session(first)
        # The startup link follows the account snapshot and its profile lock.
        second, _ = sessions.enter_context(terminal(args))
        _, _, other_cookie = archive_session(second)
        path = index + "account-status"
        status, _, index_page = request(entry, index, cookie)
        assert status == 200
        require(index_page, f'href="{path}"'.encode())
        assert b"Archive" not in index_page and b"Operations Log" not in index_page
        for route in (
            "operations", "operations/after/50", "execution/1", "artifact/1",
            "proposals", "proposal/1/review.txt", "revision/1/1", "assembly/run/1",
            "program-resources", "clearance", "account-status?profile=unrelated-synthetic",
        ):
            check_denied(request(entry, index + route, cookie))
        check_denied(submit_archive(entry, index + "proposal/1/accept", cookie, b"confirmation=" + b"0" * 64))
        check_denied(request(entry, path))
        check_denied(request(entry, path, other_cookie))
        check_denied(request(entry, path, {**cookie, "Origin": "http://example.test"}))
        check_denied(request(entry, path, {**cookie, "Sec-Fetch-Site": "cross-site"}))
        check_denied(submit_archive(entry, path, cookie, b"confirmation=" + b"0" * 64))

        # A later malformed local profile must not change the staged status.
        profile.write_bytes(b"invalid selected synthetic profile metadata")
        profile.chmod(0o600)
        status, headers, page = request(entry, path, cookie)
        assert status == 200
        require(headers["Content-Security-Policy"].encode(), b"form-action 'none'")
        require(page, b"Account status at session start")
        snapshot = re.search(rb'<pre id="account-status">(.*?)</pre>', page, re.DOTALL)
        assert snapshot and unescape(snapshot[1].decode()).encode() + b"\n" == expected
        assert b"unrelated-synthetic" not in page and b"profile-" not in page

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            check_denied(request(entry, path, cookie))
            check_denied(request(entry, index, cookie))
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert database.read_bytes() == ledger_before
        assert unrelated.read_bytes() == b"invalid unrelated synthetic profile metadata"
        assert profile.read_bytes() == b"invalid selected synthetic profile metadata"
    print("Director browser showed only the selected account status snapshot and denied unrelated views, crossed sessions, mutation and identity replacement.")


def check_console_account_status(binary, state, directory):
    state = Path(state)
    profiles = Path(directory).with_name("console profiles")
    profiles.mkdir(mode=0o700)
    unrelated = profiles / "profile-unrelated-console.json"
    unrelated.write_bytes(b"invalid unrelated synthetic account metadata")
    unrelated.chmod(0o600)
    reference = Path(directory).with_name("console-status-reference-profiles")
    reference.mkdir(mode=0o700)
    expected = subprocess.check_output(
        [binary, "auth", "status", reference, "console-probe"], timeout=12
    )
    assert expected == b"Director profile console-probe: enrollment required.\n"
    assert {entry.name for entry in reference.iterdir()} == {"auth.lock"}
    assert {entry.name for entry in profiles.iterdir()} == {unrelated.name}
    database = state / "disclosures.sqlite3"
    before = database.read_bytes()
    original = state.with_name("console-account-original")
    replacement = state.with_name("console-account-replacement")
    copied = state.with_name("console-account-copy")
    copied.mkdir(mode=0o700)
    copied_identity = copied / "director.json"
    copied_identity.write_bytes((state / "director.json").read_bytes())
    copied_identity.chmod(0o600)
    check_bad_state(
        binary, copied, b"does not match the local account, state directory, or fingerprint"
    )

    with terminal([binary, "director", "console", "--plain", state]) as (master, process):
        require(receive(master, PROMPT), b"/account-status PROFILE DIRECTORY")
        command = f"/account-status console-probe {profiles}"
        assert query(master, command) == expected.replace(b"\n", b"\r\n") + PROMPT
        require(query(master, "/account-status"), b"Use /account-status PROFILE DIRECTORY.")
        invalid = query(master, f"/account-status ../crossed {profiles}")
        require(invalid, b"profile name must use")
        assert expected.strip() not in invalid
        assert {entry.name for entry in profiles.iterdir()} == {unrelated.name}
        assert unrelated.read_bytes() == b"invalid unrelated synthetic account metadata"

        state.rename(original)
        try:
            subprocess.check_output([binary, "init", state], timeout=12)
            denied = query(master, command)
            require(denied, b"Director identity changed. Reopen the console.")
            assert expected.strip() not in denied
        finally:
            if state.exists():
                state.rename(replacement)
            original.rename(state)
        assert database.read_bytes() == before
        assert {entry.name for entry in profiles.iterdir()} == {unrelated.name}
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0
    print("Director console checked one explicit account status without creating locks and denied crossed or replaced identity.")


def check_archive(binary, state, copied, review_path, downloaded_path):
    with terminal([binary, "archive", "browse", copied]) as (master, process):
        output = receive(master, b"\r\n")
        require(output, b"does not match the local account, state directory, or fingerprint")
        if process.wait(timeout=5) == 0 or b"http://" in output:
            raise AssertionError("Archive opened with a copied Director identity")

    expected = Path(review_path).read_bytes()
    state = Path(state)
    ledger = state / "disclosures.sqlite3"
    before = ledger.read_bytes()
    with terminal([binary, "archive", "browse", state]) as (master, _):
        entry, index, cookie = archive_session(master)
        wrong_origin = {"Origin": "http://example.test"}
        proposal = index + "proposal/1"
        download = proposal + "/review.txt"
        check_denied(request(entry, entry.path, cookie))
        for path in (index, index + "proposals", proposal, download, index + "proposal/999999"):
            check_denied(request(entry, path))
        check_denied(request(entry, proposal, {**cookie, **wrong_origin}))
        check_denied(request(entry, download, {**cookie, "Sec-Fetch-Site": "cross-site"}))
        check_denied(request(entry, proposal, cookie, method="POST"))

        status, _, archive = request(entry, index, cookie)
        assert status == 200
        require(archive, b"Boolean interface")
        require(archive, b"Proposals</a>")
        status, _, listing = request(entry, index + "proposals", cookie)
        assert status == 200
        require(listing, b"Proposal 1</a>")
        require(listing, b"Page 801@1")
        if b"Exact Markdown" in listing or b"archiveProposalCanary" in listing:
            raise AssertionError("Archive proposal list included proposal body")

        status, headers, page = request(entry, proposal, cookie)
        assert status == 200
        require(headers["Content-Security-Policy"], "default-src 'none'")
        require(headers["Content-Security-Policy"], "form-action 'self'")
        assert headers["Referrer-Policy"] == "same-origin"
        require(page, b"&lt;/pre&gt;&lt;script&gt;archiveProposalCanary()&lt;/script&gt;")
        if b"<script" in page or b"<img" in page:
            raise AssertionError("Archive proposal included active markup")
        rendered = page.split(b'<pre dir="ltr">', 1)[1].split(b"</pre>", 1)[0]
        if unescape(rendered.decode()).encode() != expected:
            raise AssertionError("Browser preview differed from the exact CLI review")
        status, headers, downloaded = request(entry, download, cookie)
        assert status == 200
        require(headers["Content-Type"], "text/plain")
        require(headers["Content-Disposition"], "attachment;")
        if downloaded != expected:
            raise AssertionError("Download differed from the exact CLI review")
        target, original_code = acceptance_form(page)
        forged = original_code[:-1] + (b"0" if original_code[-1:] != b"0" else b"1")
        check_denied(submit_archive(entry, target, cookie, forged))
        check_denied(submit_archive(entry, target.replace("/1/accept", "/2/accept"), cookie, original_code))
        check_denied(submit_archive(entry, target, {}, original_code))
        check_denied(submit_archive(entry, target, cookie, original_code, **wrong_origin))
        check_denied(submit_archive(entry, target, cookie, original_code, Origin="null"))
        check_denied(submit_archive(entry, target, cookie, original_code, **{"Sec-Fetch-Site": "same-site"}))
        check_denied(request(entry, target, {**cookie, "Content-Type": "application/x-www-form-urlencoded"},
                             method="POST", body=original_code))
        assert request(entry, target, cookie)[0] == 404
        assert submit_archive(entry, target, cookie, original_code + b"x")[0] == 400
        # A second authenticated browser instance cannot use the first review.
        with terminal([binary, "archive", "browse", state]) as (second, _):
            other, other_index, other_cookie = archive_session(second)
            other_target, _ = acceptance_form(request(other, other_index + "proposal/1", other_cookie)[2])
            check_denied(submit_archive(other, other_target, other_cookie, original_code))
        _, latest_code = acceptance_form(request(entry, proposal, cookie)[2])
        assert latest_code != original_code
        check_denied(submit_archive(entry, target, cookie, original_code))
        status, _, _ = request(entry, index + "proposal/999999", cookie)
        assert status == 404

        saved = state.with_name("state-during-browser-probe")
        state.rename(saved)
        try:
            subprocess.run([binary, "init", state], check=True, capture_output=True, timeout=5)
            check_denied(request(entry, proposal, cookie))
            check_denied(submit_archive(entry, target, cookie, latest_code))
        finally:
            if state.exists():
                state.rename(state.with_name("replacement-browser-state"))
            saved.rename(state)

        if ledger.read_bytes() != before:
            raise AssertionError("Denied Archive requests changed the managed ledger")
        check_denied(submit_archive(entry, target, cookie, latest_code))
        target, code = acceptance_form(request(entry, proposal, cookie)[2])
        status, headers, _ = submit_archive(entry, target, cookie, code)
        assert status == 303 and headers["Location"] == index + "proposals"
        status, _, listing = request(entry, headers["Location"], cookie)
        assert status == 200
        require(listing, b"Accepted as 801@2")
        status, _, accepted = request(entry, proposal, cookie)
        assert status == 200 and b"Accept proposal" not in accepted
        after = ledger.read_bytes()
        check_denied(submit_archive(entry, target, cookie, code))
        assert ledger.read_bytes() == after
        audit = subprocess.check_output([binary, "log", state], timeout=10)
        assert audit.count(b'"id":"archive-proposal:1:accepted"') == 1
    Path(downloaded_path).write_bytes(downloaded)
    print("Director Archive accepted the exact proposal and refused forged, crossed and replayed confirmations.")


def check_stale_archive(binary, parent):
    state = Path(parent).with_name("browser-stale-state")
    draft = state.with_name("browser-stale-draft.json")
    review_file = state.with_name("browser-stale-review.txt")
    archive_draft = state.with_name("browser-stale-page.json")
    program, cell = "Browser stale fixture", "Invert"

    def run(*args):
        return subprocess.check_output([binary, *args], timeout=30)

    run("init", state)
    run("program", "create", state, program)
    run("cell", "create", state, program, cell)
    page = {
        "page": 901, "revision": 1, "program": program, "cell": cell,
        "director_only": False, "title": "Boolean interface", "markdown": "Reviewed fixture.",
    }
    archive_draft.write_text(json.dumps(page))
    run("archive", "publish", state, archive_draft)
    draft.write_text(json.dumps({
        "assignment": 901, "program": program, "cell": cell, "file": "invert.rs", "revision": 1,
        "brief": "Propose an Archive clarification for the reviewed Boolean interface.",
        "archive": {"page": 901, "revision": 1}, "archive_proposal": True,
    }))
    review_file.write_bytes(run("assign", "preview", state, draft))
    run("assign", "approve", state, draft, review_file)
    require(run("commission", state, "901"), b"Recorded Archive proposal 1")

    with terminal([binary, "director", "console", "--plain", state]) as (console, _), \
            terminal([binary, "archive", "browse", state]) as (master, _):
        require(receive(console, PROMPT), b"/archive-proposal ID")
        entry, index, cookie = archive_session(master)
        exact = run("archive", "review", state, "1").replace(b"\n", b"\r\n")
        transcript = query(console, "/archive-proposal 1")
        switched = review_code(transcript, exact)
        assert b"\x1b" not in transcript
        require(query(console, "/archive-proposal 999999"), b"Archive proposal is unavailable")
        require(query(console, f"/approve {switched}"), b"No pending review")

        switched = review_code(query(console, "/archive-proposal 1"), exact)
        saved = state.with_name("archive-console-original")
        replacement = state.with_name("archive-console-replacement")
        state.rename(saved)
        try:
            run("init", state)
            require(query(console, f"/approve {switched}"), b"Director identity changed")
            assert run("log", state) == b""
        finally:
            if state.exists():
                state.rename(replacement)
            saved.rename(state)

        terminal_confirmation = review_code(query(console, "/archive-proposal 1"), exact)
        proposal = index + "proposal/1"
        target, code = acceptance_form(request(entry, proposal, cookie)[2])
        page.update(revision=2, markdown="Director-authored successor.")
        archive_draft.write_text(json.dumps(page))
        run("archive", "publish", state, archive_draft)
        before = run("log", state)
        require(query(console, f"/approve {terminal_confirmation}"), b"Archive proposal base revision is stale")
        require(query(console, f"/approve {terminal_confirmation}"), b"No pending review")
        stale_review = query(console, "/archive-proposal 1")
        require(stale_review, b"Archive proposal is unavailable for acceptance.")
        assert b"Enter /approve" not in stale_review
        status, _, body = submit_archive(entry, target, cookie, code)
        assert status == 409, (status, body)
        check_denied(submit_archive(entry, target, cookie, code))
        status, _, stale = request(entry, proposal, cookie)
        assert status == 200 and b"Accept proposal" not in stale
        assert request(entry, index + "revision/901/3", cookie)[0] == 404
        assert run("log", state) == before and b'"phase":"accepted"' not in before
    print("Director Archive denied a reviewed proposal whose base advanced before submission.")
    print("Director console reviewed one Archive proposal and denied crossed, replaced-Director and stale confirmations.")


def main(binary, state, copied, program, execution, review_path, downloaded_path):
    check_console(binary, state, copied, program, execution)
    check_assignment_console(binary, state)
    check_archive(binary, state, copied, review_path, downloaded_path)
    check_operations(binary, state, execution)
    check_stale_archive(binary, state)


if __name__ == "__main__":
    if sys.argv[1] == "--clearance":
        check_clearance_browser(*sys.argv[2:])
        check_clearance_console(*sys.argv[2:])
    elif sys.argv[1] == "--console-program-resources":
        check_console_program_resources(*sys.argv[2:])
    elif sys.argv[1] == "--mission-terminal":
        check_mission_terminal(*sys.argv[2:])
    elif sys.argv[1] == "--running-status":
        check_running_status(*sys.argv[2:])
    elif sys.argv[1] == "--browser-checkpoint":
        check_browser_checkpoint(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-browser":
        check_assembly_browser(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-feedback-console":
        check_assembly_feedback_console(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-console-approval":
        check_assembly_console_approval(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-console-run":
        check_assembly_console_run(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-result":
        check_assembly_result(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-failure-diagnostics":
        check_assembly_failure_diagnostics(*sys.argv[2:])
    elif sys.argv[1] == "--assembly-console-result":
        check_assembly_console_result(*sys.argv[2:])
    elif sys.argv[1] == "--account-status":
        check_account_status(*sys.argv[2:])
        check_console_account_status(*sys.argv[2:])
    else:
        main(*sys.argv[1:])
