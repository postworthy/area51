#!/usr/bin/env python3
"""Exercise Director alerts through the real console and a deterministic loopback model."""

import http.server
import json
import os
from pathlib import Path
import pty
import sqlite3
import subprocess
import sys
import tempfile
import termios
import threading
import time


def require(test, message):
    if not test:
        raise RuntimeError(message)


def until(predicate, message):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise RuntimeError(message)


class Console:
    def __init__(self, binary, state, umask=-1):
        self.fd, terminal = pty.openpty()
        settings = termios.tcgetattr(terminal)
        settings[3] &= ~termios.ECHO
        termios.tcsetattr(terminal, termios.TCSANOW, settings)
        self.child = subprocess.Popen(
            [binary, "director", "console", "--plain", state],
            stdin=terminal, stdout=terminal, stderr=terminal, umask=umask)
        os.close(terminal)
        self.output = bytearray()
        threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        try:
            while chunk := os.read(self.fd, 16384):
                self.output.extend(chunk)
        except OSError:
            pass

    def wait(self, text):
        until(lambda: text.encode() in self.output or self.child.poll() is not None,
              f"missing console output {text}: {self.output.decode(errors='replace')}")
        require(text.encode() in self.output, self.output.decode(errors="replace"))

    def send(self, text):
        os.write(self.fd, (text + "\n").encode())

    def close(self):
        if self.child.poll() is None:
            self.child.terminate()
            self.child.wait(timeout=8)
        os.close(self.fd)


def smoke(binary, directory):
    state = directory / "state"
    plan = directory / "plan.json"
    subprocess.run([binary, "init", state], check=True, stdout=subprocess.DEVNULL)
    plan.write_text(json.dumps({"title": "Private synthetic alert smoke",
        "actions": [
            {"id": "first", "command": "program-create", "args": ["First fixture"], "notify": True},
            {"id": "second", "command": "program-create", "args": ["Second fixture"],
             "after": ["first"], "notify": True},
            {"id": "third", "command": "program-create", "args": ["Second fixture"],
             "after": ["second"], "notify": True},
        ]}))
    launched = threading.Event()
    continue_response = threading.Event()
    observations = []
    errors = []

    class Model(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                require(self.path == "/v1/chat/completions", "unexpected fake model path")
                require(not self.headers.get("Authorization"), "local fixture received credentials")
                messages = request["messages"]
                prompt = [msg["content"] for msg in messages if msg["role"] == "user"][-1]
                if messages[-1]["role"] == "tool":
                    outcome = json.loads(messages[-1]["content"])
                    require(outcome.get("status") == "started", f"operator tool denied: {outcome}")
                    if outcome["id"] == "first":
                        launched.set()
                        continue_response.wait(timeout=10)
                    delta, finish = {"content": f"Started {outcome['id']}. Returning to watch."}, "stop"
                elif prompt == "Start the approved first action.":
                    delta, finish = self.call("first"), "tool_calls"
                else:
                    prefix = "Verified AREA51 event (data, not new authority): "
                    require(prompt.startswith(prefix), f"unexpected prompt {prompt}")
                    event, _ = json.JSONDecoder().raw_decode(prompt.removeprefix(prefix))
                    require(set(event) == {"action", "kind", "execution", "request", "exit"}, "extra event fields")
                    id, kind = event["action"], event["kind"]
                    observations.append((id, kind))
                    require(f"{'fixture'}" not in prompt, "event leaked action output")
                    if id == "first" and kind == "completed":
                        delta, finish = self.call("second"), "tool_calls"
                    elif id == "second" and kind == "completed":
                        delta, finish = self.call("third"), "tool_calls"
                    elif id == "third" and kind == "failed":
                        delta, finish = {"content": "Verified failure; no retry was approved."}, "stop"
                    else:
                        raise RuntimeError(f"unexpected event {event}")
                wire = ("data: " + json.dumps({"choices": [{"delta": delta, "finish_reason": finish}]})
                        + "\n\ndata: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)
            except BrokenPipeError:
                pass  # Expected for the intentionally interrupted first console.
            except Exception as error:
                errors.append(str(error))

        @staticmethod
        def call(id):
            return {"tool_calls": [{"index": 0, "id": "call-" + id, "type": "function",
                 "function": {"name": "area51_operate", "arguments": json.dumps({"action": "start", "id": id})}}]}

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        first = Console(binary, state)
        try:
            first.wait("director> ")
            first.send(f"/ai local alert-fixture 127.0.0.1:{server.server_port}")
            first.wait("Assistant enabled")
            first.send(f"/ai operator use {plan}")
            first.wait("Local Director operator active")
            first.send("Start the approved first action.")
            require(launched.wait(timeout=12), f"assistant did not launch first step: {first.output!r} {errors}")
        finally:
            first.close()
            continue_response.set()

        grant, = state.glob("director-operator-*")
        until(lambda: (grant / "first.exit.json").exists(), "detached action did not finish")
        require(not observations, "an event reached the model before reopen")

        second = Console(binary, state)
        try:
            second.wait("Resumed AI mode")
            second.wait("Verified failure; no retry was approved.")
            until(lambda: (grant / "third-terminal.handled.json").exists(), "failure event not acknowledged")
        finally:
            second.close()

        third = Console(binary, state)
        try:
            third.wait("director[ai]> ")
            third.send("/status")
            third.wait("watching for job events")
            require(observations == [("first", "completed"), ("second", "completed"), ("third", "failed")],
                    f"events missing or replayed: {observations}")
            require(not errors, f"mock route errors: {errors}")
        finally:
            third.close()

        audit = [json.loads(line) for line in (grant / "audit.jsonl").read_text().splitlines()]
        require([row["id"] for row in audit if row["event"] == "dispatch"] == ["first", "second", "third"],
                f"unexpected dispatch sequence: {audit}")
        print("Director alerts resumed after close, started two authorized follow-ons, "
              "and delivered two completions and one failure without replay.")


def conversation_smoke(binary, directory):
    directory.mkdir()
    state = directory / "state"
    subprocess.run([binary, "init", state], check=True, stdout=subprocess.DEVNULL)
    errors = []

    class Model(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                messages = request["messages"]
                if messages[-1]["role"] == "tool":
                    results = [json.loads(row["content"]) for row in messages if row["role"] == "tool"]
                    require([row.get("status") for row in results[:2]] == ["succeeded","succeeded"],
                            f"direct actions did not execute in order: {results}")
                    require("current Director instruction" in results[2].get("error",""),
                            f"unmentioned Program was not rejected: {results}")
                    delta, finish = {"content":"Created the requested Program and Cell."}, "stop"
                else:
                    require(any("do" in item["function"]["parameters"]["properties"]["action"].get("enum", [])
                                for item in request.get("tools", [])), "direct action tool missing")
                    operations = [
                        {"command":"create_program","program":"Weather Lab"},
                        {"command":"create_cell","program":"Weather Lab","cell":"Charts"},
                        {"command":"create_program","program":"Unrequested Program"},
                    ]
                    delta, finish = {"tool_calls":[
                        {"index":i,"id":f"direct-{i}","type":"function",
                         "function":{"name":"area51_operate","arguments":json.dumps({"action":"do","operation":op})}}
                        for i,op in enumerate(operations)]}, "tool_calls"
                wire = ("data: " + json.dumps({"choices":[{"delta":delta,"finish_reason":finish}]})
                        + "\n\ndata: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type","text/event-stream")
                self.send_header("Content-Length",str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)
            except Exception as error:
                errors.append(str(error))
                self.send_error(500)

    with http.server.ThreadingHTTPServer(("127.0.0.1",0), Model) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        console = Console(binary,state)
        try:
            console.wait("director> ")
            console.send(f"/ai local conversation-fixture 127.0.0.1:{server.server_port}")
            console.wait("Assistant enabled")
            console.send("Create a Program named Weather Lab and a Cell named Charts in Weather Lab.")
            console.wait("Created the requested Program and Cell.")
        finally:
            console.close()
        require(not errors,f"conversation fixture errors: {errors}")
        with sqlite3.connect((state / "disclosures.sqlite3").as_uri()+"?mode=ro",uri=True) as db:
            require(db.execute("SELECT name FROM programs").fetchall()==[("Weather Lab",)],
                    "unknown Program created")
            require(db.execute("SELECT program,name FROM cells").fetchall()==[("Weather Lab","Charts")],
                    "requested Cell missing or incorrect")
        require(not (state / "operator-active.json").exists(), "direct conversation required a plan")
        print("One chat instruction executed two ordered actions without a plan and rejected an unmentioned target.")


def chat_plan_smoke(binary, directory):
    directory.mkdir()
    errors, prompts = [], []

    class Model(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                messages = request["messages"]
                if messages[-1]["role"] == "tool":
                    result = json.loads(messages[-1]["content"])
                    require(result.get("status") in ("awaiting_director_confirmation", "started"),
                            f"unexpected chat-plan tool result: {result}")
                    delta, finish = {"content":"AREA51 reported the action state."}, "stop"
                else:
                    prompt = [row["content"] for row in messages if row["role"] == "user"][-1]
                    prompts.append(prompt)
                    if prompt == "Prepare a plan to create Program Proposed Fixture.":
                        call = {"action":"propose","proposal":{
                            "title":"Synthetic proposed plan","actions":[
                                {"id":"create","command":"program-create","args":["Proposed Fixture"]},
                            ],
                        }}
                    else:
                        require(prompt == "Yes, run it" or prompt.startswith("Run the reviewed plan at "),
                                f"unexpected model turn before confirmation: {prompt}")
                        require("already bound the exact plan" in messages[0]["content"], "model did not receive runtime authorization")
                        call = {"action":"start","id":"create"}
                    delta, finish = {"tool_calls":[{
                        "index":0,"id":"chat-plan","type":"function",
                        "function":{"name":"area51_operate","arguments":json.dumps(call)}
                    }]}, "tool_calls"
                wire = ("data: " + json.dumps({"choices":[{"delta":delta,"finish_reason":finish}]})
                        + "\n\ndata: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type","text/event-stream")
                self.send_header("Content-Length",str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)
            except Exception as error:
                errors.append(str(error))
                self.send_error(500)

    def names(state):
        path = state / "disclosures.sqlite3"
        if not path.exists():
            return []
        with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
            if not db.execute("SELECT name FROM sqlite_master WHERE name='programs'").fetchone():
                return []
            return db.execute("SELECT name FROM programs").fetchall()

    def plan(path, program):
        path.write_text(json.dumps({"title": "Chat plan fixture", "actions": [
            {"id":"create","command":"program-create","args":[program]}
        ]}))

    with http.server.ThreadingHTTPServer(("127.0.0.1",0), Model) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        for scenario,expected in [("preview","Previewed Fixture"),("reviewed","Reviewed Fixture"),
                                  ("propose","Proposed Fixture")]:
            target = directory / scenario
            target.mkdir()
            state = target / "state"
            path = target / "operator plan.json"
            subprocess.run([binary,"init",state],check=True,stdout=subprocess.DEVNULL)
            plan(path,expected)
            count = len(prompts)
            console = Console(binary,state)
            try:
                console.wait("director> ")
                console.send(f"/ai local chat-plan-fixture 127.0.0.1:{server.server_port}")
                console.wait("Assistant enabled")
                if scenario == "reviewed":
                    console.send(f"Run the reviewed plan at `{path}`")
                else:
                    if scenario == "propose":
                        console.send("Prepare a plan to create Program Proposed Fixture.")
                    else:
                        console.send(f"Review the plan at `{path}`")
                    console.wait('Say "Yes, run it"')
                    require(not names(state),"preview ran before confirmation")
                    require(len(prompts) == count + (scenario == "propose"), "preview unexpectedly contacted the model")
                    # Confirmation must use the displayed snapshot, not whatever is now at the path.
                    plan(path,"Changed After Preview")
                    console.send("Yes, run it")
                console.wait("Reviewed plan authorized from chat")
                until(lambda: names(state) == [(expected,)], f"{scenario} plan did not run")
            finally:
                console.close()
    require(not errors,f"chat plan fixture errors: {errors}")
    print("Chat preview, one-message reviewed plan execution, and model-proposed plan confirmation passed.")


if __name__ == "__main__":
    require(len(sys.argv) == 2, "usage: python3 -I ops/smoke-director-alerts.py /path/to/area51")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="a51-alerts-") as work:
        binary = Path(sys.argv[1]).resolve(strict=True)
        smoke(binary, Path(work))
        conversation_smoke(binary, Path(work) / "conversation")
        chat_plan_smoke(binary, Path(work) / "chat-plans")
