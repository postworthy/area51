#!/usr/bin/env python3
"""Qualify Director chat queueing through two isolated pinned-TLS Native runs."""

import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import threading

# Share the real-console PTY and bounded observation helper with alert smoke.
spec = importlib.util.spec_from_file_location(
    "area51_alert_smoke", Path(__file__).with_name("smoke-director-alerts.py")
)
common = importlib.util.module_from_spec(spec)
spec.loader.exec_module(common)
Console, require, until = common.Console, common.require, common.until


def smoke(binary, root):
    state = root / "director"
    checkout = root / "checkout"
    checkout.mkdir()
    program, cell = "Queue qualification", "Synthetic patches"
    ids = [8611, 8612, 8613]
    files, fixtures = [], []
    log = (root / "commands.log").open("wb")

    def cli(*args, output=log):
        subprocess.run([binary, *args], check=True, stdout=output, stderr=log, timeout=60)

    def write(name, value):
        target = root / name
        target.write_text(json.dumps(value))
        return target

    cli("init", state)
    cli("program", "create", state, program)
    cli("cell", "create", state, program, cell)
    for assignment in ids:
        path = f"rule-{assignment}.rs"
        page = f"SYNTHETIC-QUEUE-{assignment}"
        body = f"// {page}\npub fn threshold() -> u32 {{ 41 }}\n"
        (checkout / path).write_text(body)
        row = {"path": path, "name": path, "revision": 1}
        files.append(row)
        write(f"{assignment}.draft", {
            "assignment": assignment, "program": program, "cell": cell,
            "brief": f"Update synthetic queue fixture rule {assignment}.",
            "paged_model_input_bytes": 128, "inputs": [row],
            "patch": {
                "writes": [{"path": path, "base_revision": 1, "output_revision": 2}],
                "initial_edit_bytes": 16, "max_edit_bytes": 64,
            },
        })
        fixtures.append({"assignment": assignment, "fixture": {
            "path": path, "revision": 1, "offset": 3, "length": len(page),
            "page": page, "excluded": [], "finish": True,
            "files": [{"path": path, "base_revision": 1,
                       "base_sha256": hashlib.sha256(body.encode()).hexdigest(),
                       "hunks": [{"offset": body.index("41"), "expected": "41", "replacement": "42"}]}],
        }})
    source = write("checkout.json", {"program": program, "cell": cell, "files": files})
    with (root / "checkout.review").open("wb") as out:
        cli("source", "checkout-preview", state, checkout, source, output=out)
    cli("source", "checkout-approve", state, checkout, source, root / "checkout.review")
    for assignment in ids:
        with (root / f"{assignment}.review").open("wb") as out:
            cli("assign", "repository-preview", state, root / f"{assignment}.draft", output=out)
        cli("assign", "repository-approve", state, root / f"{assignment}.draft",
            root / f"{assignment}.review")

    scenario = write("queue.json", fixtures)
    provider = subprocess.Popen(
        [binary, "poc", "repository-queue-fixture", state, scenario],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    provider_log = bytearray()

    def observe():
        with (root / "provider.log").open("wb") as evidence:
            while line := provider.stdout.readline():
                evidence.write(line)
                evidence.flush()
                provider_log.extend(line)

    threading.Thread(target=observe, daemon=True).start()
    errors, calls = [], {}
    jobs = None

    def db_query(query):
        with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
            return db.execute(query).fetchall()

    try:
        until(lambda: b"fixture approvals" in provider_log or provider.poll() is not None,
              "fixture did not issue pinned loopback approvals")
        match = re.search(rb"fixture approvals (\d+) (\d+) (\d+)", provider_log)
        require(match, provider_log.decode(errors="replace"))
        approvals = list(map(int, match.groups()))
        submit = "Queue reviewed repository approvals " + ", ".join(map(str, approvals)) + "."
        inspect = "Show the repository inference queue."
        follow = "Show the final repository inference queue."

        class Model(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                try:
                    body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    require(self.path == "/v1/chat/completions" and not self.headers.get("Authorization"),
                            "Director fixture received an unexpected route or bearer")
                    messages = body["messages"]
                    prompt = [row["content"] for row in messages if row["role"] == "user"][-1]
                    if messages[-1]["role"] == "tool":
                        results = [json.loads(row["content"]) for row in messages if row["role"] == "tool"]
                        require(all(row.get("status") == "succeeded" for row in results), str(results))
                        rendered = " ".join(row["output"] for row in results)
                        if prompt == submit:
                            require(rendered.count("Queued repository inference job") == 3, rendered)
                            text = "All three approvals are queued."
                        elif prompt == inspect:
                            require("| dispatched" in rendered and rendered.count("| queued") == 2, rendered)
                            text = "One active and two pending."
                        elif prompt == follow:
                            require(rendered.count("| completed") == 2 and "| cancelled" in rendered, rendered)
                            text = "Two completed and one cancelled."
                        else:
                            require("Cancelled queued repository inference job" in rendered, rendered)
                            text = "Pending job cancelled."
                        delta, finish = {"content": text}, "stop"
                    else:
                        if prompt == submit:
                            ops = [{"command": "queue_repository_approval", "approval": id} for id in approvals]
                        elif prompt in (inspect, follow):
                            ops = [{"command": "list_repository_queue"}]
                        else:
                            require(jobs and prompt == f"Cancel repository queue job {jobs[1]}.", prompt)
                            ops = [{"command": "cancel_repository_job", "job": jobs[1]}]
                        calls[prompt] = calls.get(prompt, 0) + 1
                        delta, finish = {"tool_calls": [
                            {"index": i, "id": f"queue-{i}", "type": "function",
                             "function": {"name": "area51_operate", "arguments": json.dumps(
                                 {"action": "do", "operation": op})}}
                            for i, op in enumerate(ops)
                        ]}, "tool_calls"
                    wire = ("data: " + json.dumps({"choices": [{"delta": delta, "finish_reason": finish}]})
                            + "\n\ndata: [DONE]\n\n").encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(wire)))
                    self.end_headers()
                    self.wfile.write(wire)
                except Exception as error:
                    errors.append(str(error))
                    self.send_error(500)

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            console = Console(binary, state)
            try:
                console.wait("director> ")
                console.send(f"/ai local queue-fixture 127.0.0.1:{server.server_port}")
                console.wait("Assistant enabled")
                console.send(submit)
                console.wait("All three approvals are queued.")
            finally:
                (root / "console-first.log").write_bytes(console.output)
                console.close()
            jobs = [row[0] for row in db_query("SELECT id FROM repository_inference_queue ORDER BY id")]
            require(len(jobs) == 3, f"unexpected queue jobs {jobs}")

            provider.stdin.write(b"s")
            provider.stdin.flush()
            until(lambda: b"first provider request is active" in provider_log or provider.poll() is not None,
                  "first fixture request never crossed the broker")
            require(b"first provider request is active" in provider_log, provider_log.decode(errors="replace"))
            console = Console(binary, state)
            try:
                console.wait("Resumed AI mode")
                console.send(inspect)
                console.wait("One active and two pending.")
                console.send(f"Cancel repository queue job {jobs[1]}.")
                console.wait("Pending job cancelled.")
                provider.stdin.write(b"c")
                provider.stdin.flush()
                require(provider.wait(timeout=45) == 0, provider_log.decode(errors="replace"))
                console.send(follow)
                console.wait("Two completed and one cancelled.")
            finally:
                (root / "console-reconnect.log").write_bytes(console.output)
                console.close()
        require(not errors and len(calls) == 4 and set(calls.values()) == {1}, (errors, calls))
        observed = [(int(id), int(turn)) for id, turn in re.findall(
            rb"provider Assignment (\d+) turn (\d+)", provider_log)]
        require(observed == [(id, turn) for id in (ids[0], ids[2]) for turn in range(1, 4)], observed)
        require(db_query("SELECT count(DISTINCT account_key) FROM repository_inference_queue") == [(1,)],
                "fixture jobs did not share one account identity")
        for assignment, status, bindings in db_query(
            "SELECT q.assignment,q.state,count(b.execution) FROM repository_inference_queue q "
            "LEFT JOIN inference_bindings b ON b.approval=q.approval GROUP BY q.id ORDER BY q.id"
        ):
            expected = ("cancelled", 0) if assignment == ids[1] else ("completed", 1)
            require((status, bindings) == expected, (assignment, status, bindings))
        require(not any((state / "worker-runs").iterdir()), "repository guest scratch survived")
        print("RW-06 pinned TLS: 3 same-account chat submissions, 2 isolated runs, "
              "6 confirmed requests, 1 cancelled before any send, 0 replays.")
    finally:
        if provider.poll() is None:
            provider.terminate()
            provider.wait(timeout=10)


if __name__ == "__main__":
    require(len(sys.argv) == 3, "usage: smoke-repository-queue.py /installed/area51 /new/evidence-dir")
    os.umask(0o077)
    evidence = Path(sys.argv[2]).resolve()
    evidence.mkdir(mode=0o700)
    smoke(Path(sys.argv[1]).resolve(strict=True), evidence)
