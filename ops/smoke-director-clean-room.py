#!/usr/bin/env python3
"""Drive an exactly reviewed synthetic Research probe through the Director console."""

import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time


def run(binary, reference, directory):
    spec = importlib.util.spec_from_file_location(
        "director_alert_fixture", Path(__file__).with_name("smoke-director-alerts.py")
    )
    fixture = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(fixture)
    state = directory / "state"
    draft = directory / "draft.json"
    reference_review = directory / "reference.review"
    probe = directory / "probe.json"
    probe_review = directory / "probe.review"
    plan = directory / "plan.json"
    canary = "synthetic-evidence-stays-private"
    for command in (
        ("init", state),
        ("program", "create", state, "Fixture"),
        ("cell", "create", state, "Fixture", "Research"),
    ):
        subprocess.run([binary, *command], check=True, stdout=subprocess.DEVNULL)
    draft.write_text(json.dumps(dict(
        program="Fixture", cell="Research", name="reference", revision=1, assignment=12,
        expires_at=int(time.time()) + 600,
    )))
    reference_review.write_bytes(subprocess.check_output([
        binary, "source", "reference-preview", state, draft, reference,
    ]))
    subprocess.run([
        binary, "source", "reference-approve", state, draft, reference, reference_review,
    ], check=True, stdout=subprocess.DEVNULL)
    probe.write_text(json.dumps(dict(request=1, args=["--unique"], stdin=list((canary + "\n").encode()))))
    probe_review.write_bytes(subprocess.check_output([
        binary, "source", "reference-observe-preview", state, draft, reference_review, probe,
    ]))
    paths = [draft, reference_review, probe, probe_review]
    plan.write_text(json.dumps({
        "title": "Approved synthetic Research observation",
        "files": {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths},
        "actions": [{
            "id": "observe", "command": "clean-room-observation-run",
            "args": [str(path) for path in paths],
        }],
    }))
    model_input = []
    completed = threading.Event()
    spec_completed = threading.Event()
    model_store = directory / "offline-models"
    (model_store / "blobs").mkdir(parents=True)
    (model_store / "manifests").mkdir()
    model_digest = "a" * 64
    spec_request = f"Preview a Research specification using {model_store} fixture:1 {model_digest}"
    errors = []

    class Model(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                assert canary.encode() not in raw
                assert not self.headers.get("Authorization")
                body = json.loads(raw)
                model_input.extend(body["messages"])
                last = body["messages"][-1]
                reply, finish = {"content": "Research observation completed."}, "stop"
                call = None
                if last["role"] == "tool":
                    result = json.loads(last["content"])
                    if result.get("id") == "observe":
                        assert result["status"] == "started", result
                        reply = {"content": "Started the approved synthetic observation."}
                    else:
                        assert result.get("status") in ("awaiting_director_confirmation", "started"), result
                        reply = {"content": "Research review stage recorded."}
                elif last["content"].startswith("Verified AREA51 event"):
                    event = json.JSONDecoder().raw_decode(last["content"].split(": ", 1)[1])[0]
                    assert event["kind"] == "completed" and event["exit"] == 0, event
                    if event["action"] == "observe":
                        completed.set()
                    elif event["action"] == "spec-preview":
                        spec_completed.set()
                    else:
                        raise AssertionError(event)
                elif last["content"] == spec_request:
                    call = {"action":"draft_clean_room_spec","spec_plan":{
                        "observation_steps":["observe"],"brief":"Describe ordinary fixture behavior",
                        "models":str(model_store),"model":"fixture:1","model_sha256":model_digest,
                    }}
                elif last["content"] == "Yes, run it":
                    raise AssertionError("approved spec preview must launch without model interpretation")
                else:
                    assert last["content"] == "Start the approved Research observation.", last
                    call = {"action":"start","id":"observe"}
                if call:
                    reply, finish = {"tool_calls": [{
                        "index": 0, "id": "probe-control", "type": "function", "function": {
                            "name": "area51_operate",
                            "arguments": json.dumps(call),
                        },
                    }]}, "tool_calls"
                wire = ("data: " + json.dumps({"choices": [{"delta": reply, "finish_reason": finish}]})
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
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        console = fixture.Console(binary, state)
        try:
            console.wait("director> ")
            console.send(f"/ai local fixture 127.0.0.1:{server.server_port}")
            console.wait("Assistant enabled")
            console.send(f"/ai operator use {plan}")
            console.wait("Local Director operator active")
            console.send("Start the approved Research observation.")
            console.wait("Started the approved synthetic observation.")
            fixture.until(completed.is_set, "no verified observation event reached the console")
            console.send("/ai operator files")
            console.wait("observe | exit 0")
            console.send(spec_request)
            console.wait('Say "Yes, run it"')
            assert not list(state.glob("director-operator-*/spec-preview.stdout"))
            console.send("Yes, run it")
            fixture.until(spec_completed.is_set, "no verified private spec preview reached the console")
            console.send("/ai operator files")
            console.wait("spec-preview | exit 0")
        finally:
            (directory / "console.log").write_bytes(console.output)
            console.close()
            server.shutdown()
            worker.join(timeout=5)
    assert not errors, errors
    receipts = list(state.glob("director-operator-*/observe.receipt.json"))
    assert len(receipts) == 1 and receipts[0].stat().st_mode & 0o777 == 0o600
    receipt = json.loads(receipts[0].read_bytes())
    assert bytes(receipt["stdout"]).decode() == canary + "\n"
    preview, = state.glob("director-operator-*/spec-preview.stdout")
    assert canary in json.loads(preview.read_bytes())["prompt"]
    assert canary not in json.dumps(model_input)
    with sqlite3.connect((state / "disclosures.sqlite3").as_uri()+"?mode=ro", uri=True) as db:
        assert db.execute("SELECT count(*) FROM research_observation_receipts").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM research_model_attempts").fetchone() == (0,)
    assert not any(path.is_socket() for path in state.rglob("*"))
    print("PASS Director console dispatched a reviewed synthetic probe; receipt remained private.")
    print("PASS Director console drafted a private spec preview from a completed probe without dispatching inference.")


def intake(binary, reference, directory):
    spec = importlib.util.spec_from_file_location(
        "director_alert_fixture", Path(__file__).with_name("smoke-director-alerts.py")
    )
    fixture = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(fixture)
    state = directory / "state"
    subprocess.run([binary, "init", state], check=True, stdout=subprocess.DEVNULL)
    brief = f"Plan a legacy clean-room workflow for {reference}."
    review_request = "Show me the exact intake review."
    reference_digest = hashlib.sha256(reference.read_bytes()).hexdigest()
    events = []
    errors = []
    ended = threading.Event()
    admitted = threading.Event()

    class Model(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                assert reference_digest.encode() not in raw
                body = json.loads(raw)
                last = body["messages"][-1]
                call = None
                if last["role"] == "tool":
                    outcome = json.loads(last["content"])
                    assert outcome["status"] in ("awaiting_director_confirmation", "started"), outcome
                elif last["content"] == brief:
                    call = {"action":"do","operation":{
                        "command":"propose_clean_room_intake","program":"One Brief Fixture",
                        "research_cell":"Research","implementation_cell":"Implementation","path":str(reference),
                    }}
                elif last["content"] == review_request:
                    raise AssertionError("exact local review request should not need model interpretation")
                elif last["content"] == "Yes, run it":
                    raise AssertionError("exact confirmation must not need the model to launch")
                else:
                    prefix = "Verified AREA51 event (data, not new authority): "
                    assert last["content"].startswith(prefix), last
                    event = json.JSONDecoder().raw_decode(last["content"].removeprefix(prefix))[0]
                    action = event["action"]
                    assert event["kind"] == "completed", event
                    events.append(action)
                    if action == "reference-review":
                        ended.set()
                    elif action == "reviewed-1":
                        admitted.set()
                    else:
                        raise AssertionError(event)
                delta, finish = {"content":"Prepared or reported the named operation."}, "stop"
                if call is not None:
                    delta, finish = {"tool_calls":[{
                        "index":0, "id":"intake-fixture", "type":"function", "function":{
                            "name":"area51_operate","arguments":json.dumps(call),
                        },
                    }]}, "tool_calls"
                wire = ("data: " + json.dumps({"choices":[{"delta":delta,"finish_reason":finish}]})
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
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        console = fixture.Console(binary, state)
        try:
            console.wait("director> ")
            console.send(f"/ai local fixture 127.0.0.1:{server.server_port}")
            console.wait("Assistant enabled")
            console.send("/ai operator on")
            console.wait("Direct AREA51 actions enabled")
            console.send(brief)
            console.wait('Say "Yes, run it"')
            assert not (state / "disclosures.sqlite3").exists()
            console.send("Yes, run it")
            console.wait("Reviewed plan authorized from chat")
            fixture.until(ended.is_set, "no private reference preview completed")
            console.send("/ai operator files")
            console.wait("reference-review | exit 0")
            with sqlite3.connect((state / "disclosures.sqlite3").as_uri()+"?mode=ro", uri=True) as db:
                assert db.execute("SELECT count(*) FROM research_reference_grants").fetchone() == (0,)
            console.send(review_request)
            console.wait("Director-only exact review")
            console.wait(reference_digest)
            with sqlite3.connect((state / "disclosures.sqlite3").as_uri()+"?mode=ro", uri=True) as db:
                assert db.execute("SELECT count(*) FROM research_reference_grants").fetchone() == (0,)
            console.send("Yes, run it")
            console.wait("Reviewed clean-room action reviewed-1 | started")
            fixture.until(admitted.is_set, "no exact intake approval completed")
        finally:
            (directory / "intake-console.log").write_bytes(console.output)
            console.close()
            server.shutdown()
            worker.join(timeout=5)
    assert not errors, errors
    assert events == ["reference-review", "reviewed-1"], events
    review, = state.glob("director-operator-*/reference-review.stdout")
    rendered = json.loads(review.read_bytes())
    assert rendered["cell"] == "Research"
    assert rendered["sha256"] == reference_digest
    with sqlite3.connect((state / "disclosures.sqlite3").as_uri()+"?mode=ro", uri=True) as db:
        assert db.execute("SELECT name FROM cells ORDER BY name").fetchall() == [("Implementation",), ("Research",)]
        assert db.execute("SELECT count(*) FROM research_reference_grants").fetchone() == (1,)
    print("PASS one brief produced a private intake preview, and a separate chat confirmation admitted the exact binary.")


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 4:
        raise SystemExit("usage: smoke-director-clean-room.py INSTALLED_AREA51 SYNTHETIC_ELF NEW_EVIDENCE_DIRECTORY")
    binary, reference, evidence = map(lambda name: Path(name).resolve(), sys.argv[1:])
    evidence.mkdir(mode=0o700)
    # Keep the control directory name short for the bounded guest socket path.
    with tempfile.TemporaryDirectory(prefix="a51-dcr-", dir="/tmp") as work:
        root = Path(work)
        try:
            (root / "intake").mkdir(mode=0o700)
            (root / "dispatch").mkdir(mode=0o700)
            intake(binary, reference, root / "intake")
            run(binary, reference, root / "dispatch")
        finally:
            for log in (root / "intake/intake-console.log", root / "dispatch/console.log"):
                if log.exists():
                    (evidence / log.name).write_bytes(log.read_bytes())
