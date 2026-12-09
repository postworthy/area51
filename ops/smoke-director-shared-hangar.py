#!/usr/bin/env python3
"""Drive reviewed synthetic workflows through the installed Director console."""

import hashlib
import http.server
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time


def smoke(binary, baseline, root, claude_oci=False, elf=False, packaged=False, local_recipient=None,
          local_assignment=7310, confirm_recipient=False, default_catalog=False, inline_assignment=False,
          inline_playbook=None, resume_inline=False, resume_oracles=False):
    spec = importlib.util.spec_from_file_location(
        "console_fixture", Path(__file__).with_name("smoke-director-alerts.py"))
    fixture = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(fixture)
    root.mkdir(mode=0o700)
    if inline_assignment:
        state = Path(tempfile.mkdtemp(prefix="a51-inline-assignment-", dir="/tmp")) / "state"
        (root / "state.path").write_text(str(state) + "\n")
    else:
        state = Path((baseline / "state.path").read_text().strip()).resolve()
    assert state.name == "state"
    if claude_oci:
        assert state == (baseline / "state").resolve(), "smoke must use its own synthetic state"
    elif not inline_assignment:
        prefix = ("a51-default-oci-state." if default_catalog else
                  "a51-native-elf-state." if elf else "a51-native-oci-state.")
        assert state.parent.name.startswith(prefix)
    def read(name):
        return json.loads((baseline / name).read_bytes())
    def write(name, body):
        file = root / name
        file.write_text(json.dumps(body))
        return str(file)
    def sql(statement, *args):
        with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
            return db.execute(statement, args).fetchall()

    if inline_assignment:
        source = write("seed-source.json", dict(program="Synthetic", cell="Build", file="input.rs",
                       revision=1, contents="// inline-source-canary-not-for-chat\n"))
        for args in (("init", state), ("program", "create", state, "Synthetic"),
                     ("cell", "create", state, "Synthetic", "Build"),
                     ("source", "publish-named", state, source)):
            subprocess.run([binary, *args], check=True, stdout=subprocess.DEVNULL)

    # No plan file is supplied to the Director. The model fixture proposes
    # typed steps from each operator instruction. Test drafts wrap only
    # exact IDs, paths, and the independently determined expected case.
    if not claude_oci and local_recipient is None and not default_catalog and not inline_assignment:
        if elf:
            research = read("draft.json")
            recipient = read("7311.json")
            # The exact ELF has already been admitted to Research by the
            # synthetic Director. Do not send its bytes to the model.
            binary_input = Path((baseline / "reference.path").read_text().strip())
        else:
            research = read("window-assignment.json")
            recipient = read("implementation-assignment.json")
            binary_input = root / "reviewed-synthetic-input.bin"
            reference = (baseline / "table.bin").read_bytes() + b"fresh-synthetic-run"
            binary_input.write_bytes(reference)
            research["opaque_input"]["sha256"] = hashlib.sha256(reference).hexdigest()
        research["assignment"] = 4100
        research_draft = write("research.json", research)
        recipient_drafts = [write(f"recipient-{ident}.json", dict(recipient, assignment=ident))
                            for ident in (4101, 4102, 4103)]

    errors = []
    watched = []
    agenda = []
    serial = 0

    class Model(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            nonlocal serial
            try:
                assert not self.headers.get("Authorization")
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                packet = json.loads(raw)
                messages = packet["messages"]
                if inline_assignment:
                    tool = next((entry["function"] for entry in packet.get("tools", [])
                                 if entry["function"]["name"] == "area51_operate"), None)
                    if tool is not None:
                        fields = tool["parameters"]["properties"]
                        assert "review_steps" in fields["action"]["enum"]
                        assert fields["review_steps"]["type"] == "array"
                private_markers = (
                    (b"AREA51 signed-out Claude OCI review v1", b"Exact expected inert artifact",
                     b"pub fn score() -> u16 { 1730 }", b"sk-ant-api03-area51-synthetic-loopback-only")
                    if claude_oci else
                    (b"opaque-elf-never-model-visible", b"Process exit status: 77", b"reviewed-binary.elf")
                    if elf else (b"outside-window-canary", b"not-for-release", b"4,199", b"private-table.bin")
                )
                if packaged:
                    private_markers += (b"package-recipe-director-only-canary",)
                if local_recipient or inline_playbook:
                    private_markers += (b"first_prompt", b"second_prompt_template", b"model_manifest_sha256")
                if inline_playbook:
                    # The model is allowed to repeat the Director's named
                    # recipient coordinates and its own typed selector.
                    private_markers = tuple(x for x in private_markers if x != b"model_manifest_sha256")
                    private_markers += (b"offline-recipient-draft-",
                                        b"clearance-draft-", b"implementation-release-approval")
                if default_catalog:
                    private_markers += (b"default_checked_installation", b"quarantine_receipt_sha256")
                if inline_assignment:
                    private_markers += (b"inline-source-canary-not-for-chat", b"assignment-draft-")
                inspected = raw
                if inline_playbook:
                    # A previously generated request is legitimately echoed
                    # as an assistant tool call, not as broker disclosure.
                    inspected = json.dumps([{k:v for k,v in msg.items() if k != "tool_calls"}
                                           for msg in messages]).encode()
                for blocked in private_markers:
                    assert blocked not in inspected, f"private marker entered Director model context: {blocked!r}"
                last = messages[-1]
                user = next((msg.get("content", "") for msg in reversed(messages) if msg["role"] == "user"), "")
                if user.startswith("Verified AREA51 event"):
                    event = json.JSONDecoder().raw_decode(user.split(": ", 1)[1])[0]
                    if last["role"] == "user":
                        watched.append(event)
                    delta, finish = {"content": "Verified job event recorded."}, "stop"
                elif last["role"] == "tool":
                    result = json.loads(last["content"])
                    assert "error" not in result or result["error"] == "", result
                    assert result.get("status") in (None, "started", "awaiting_director_confirmation"), result
                    if "actions" in result and "scope" in result:
                        assert result["scope"] == "shared Hangar workflow"
                        ids = {step["id"] for step in result["actions"]}
                        if default_catalog:
                            assert {"oci-default-prepare", "oci-default-catalog-preview",
                                    "oci-default-catalog-approve"} <= ids
                        if claude_oci:
                            assert {"claude-oci-preview", "claude-oci-approve", "claude-oci-run"} <= ids
                        else:
                            assert "repository-observation-fixture" in ids
                            if packaged:
                                assert {"oci-package-preview", "oci-package-catalog-preview"} <= ids
                        assert "clean-room-spec-run" not in ids
                    delta, finish = self.step()
                else:
                    assert agenda, f"Unexpected model request: {user}"
                    delta, finish = self.step()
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

        @staticmethod
        def step():
            nonlocal serial
            if not agenda:
                return {"content": f"Fixture tool turn {serial} complete."}, "stop"
            call = agenda.pop(0)
            serial += 1
            return {"tool_calls": [{"index": 0, "id": f"shared-{serial}", "type": "function",
                                    "function": {"name": "area51_operate", "arguments": json.dumps(call)}}]}, "tool_calls"

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        console = fixture.Console(binary, state, umask=0o022 if claude_oci else -1)

        def wait_new(text, start):
            fixture.until(lambda: text.encode() in console.output[start:] or bool(errors)
                          or console.child.poll() is not None, f"console did not show {text}")
            assert not errors, errors
            assert text.encode() in console.output[start:], bytes(console.output[start:])

        def send(message, calls=(), expect=None):
            assert not agenda and not errors, errors
            start = len(console.output)
            goal = serial + len(calls)
            agenda.extend(calls)
            console.send(message)
            if calls:
                wait_new(f"Fixture tool turn {goal} complete.", start)
            if expect:
                wait_new(expect, start)

        def action(name, command, *args, after=()):
            return dict(id=name, command=command, args=[str(arg) for arg in args], after=list(after))

        def await_evidence(predicate, message, timeout=90):
            deadline = time.monotonic() + timeout
            while not predicate() and not errors and console.child.poll() is None and time.monotonic() < deadline:
                time.sleep(.05)
            assert not errors, errors
            assert predicate(), message

        def status(event, expected):
            await_evidence(lambda: any(e["action"] == event and e["exit"] is not None
                                        for e in watched), f"missing verified event {event}")
            assert not errors, errors
            assert any(e["action"] == event and e["exit"] == expected for e in watched), (
                event, expected, [e for e in watched if e["action"] == event])

        def plan(brief, actions, files=(), start=(), catalog=False):
            proposal = dict(action="propose", proposal=dict(title="Shared Hangar steps", actions=actions, files=list(files)))
            send(brief, [dict(action="catalog"), proposal] if catalog else [proposal], "Review fingerprint")
            if all(step["command"] == "repository-assembly-preview" and not step["after"] for step in actions):
                send("Yes, run it", expect=f"Reviewed shared preview {actions[-1]['id']} | started")
            else:
                send("Yes, run it", [dict(action="start", id=item) for item in start])

        def review(ids):
            send("Show the exact repository reviews privately for these completed steps.",
                 [dict(action="review_steps", review_steps=ids)], "Director-only exact review")
            # This confirmation must take the trusted local path, never a
            # model interpretation of the displayed private review body.
            send("Yes, run it", expect=f"Reviewed clean-room action reviewed-{len(ids)} | started")

        def complete_review(ids):
            for item in ids:
                status(item, 0)
            before = len(watched)
            review(ids)
            await_evidence(lambda: sum(event["action"].startswith("reviewed-") and event["exit"] == 0
                                        for event in watched[before:]) == len(ids) or bool(errors),
                          "exact review approval did not complete")
            assert not errors, errors

        def inline(brief, command, action_id, draft, **args):
            send(brief, [dict(action="do", operation=dict(command=command, draft=draft, **args))],
                 "Review fingerprint")
            send("Yes, run it", expect=f"Reviewed shared preview {action_id} | started")
            status(action_id, 0)

        def run_local(assignment, seconds, expires_at=None):
            route = dict(inline_playbook, turn_seconds=seconds,
                         expires_at=expires_at or int(time.time()) + 880)
            before = sql("SELECT id FROM executions WHERE assignment=?", assignment)
            assert before == []
            inline(f"Privately draft the local inference recipient preview for Assignment {assignment}. "
                   f"Use model store {route['model_store']}, model {route['model']}, "
                   f"manifest {route['model_manifest_sha256']}. Preview only.",
                   "propose_repository_local_preview", "repository-local-preview", route,
                   assignment=assignment)
            assert sql("SELECT id FROM executions WHERE assignment=?", assignment) == before
            send("Show the exact completed offline recipient review privately.",
                 [dict(action="review_steps", review_steps=["repository-local-preview"])],
                 "Director-only exact review")
            assert sql("SELECT id FROM executions WHERE assignment=?", assignment) == before
            start = len(watched)
            send("Yes, run it", expect="Reviewed clean-room action reviewed-1 | started")
            deadline = time.monotonic() + seconds * 2 + 100
            while not errors and console.child.poll() is None and time.monotonic() < deadline:
                final = [e for e in watched[start:] if e["action"] == "reviewed-1" and e["exit"] is not None]
                if final:
                    assert final[0]["exit"] == 0, final
                    return
                time.sleep(.1)
            raise AssertionError(("local exact approval did not complete", errors, watched[start:]))

        try:
            fixture.until(lambda: b"director> " in console.output or
                          b"director[ai]> " in console.output or console.child.poll() is not None,
                          "Director console did not reach its prompt")
            assert b"director> " in console.output or b"director[ai]> " in console.output
            send(f"/ai local fixture 127.0.0.1:{server.server_port}", expect="Assistant enabled")
            if inline_assignment:
                draft = dict(assignment=4820, program="Synthetic", cell="Build",
                             output="src/input.rs", output_revision=2,
                             inputs=[dict(name="input.rs", path="src/input.rs", revision=1)],
                             brief="Proposed synthetic inline brief")
                approved = "SELECT assignment FROM repository_assignment_approvals ORDER BY assignment"
                send("Draft an ordinary repository Assignment to update the reviewed named input in Build.",
                     [dict(action="draft_assignment", assignment_draft=draft)],
                     "Review fingerprint")
                assert b"Director-only private draft" in console.output
                assert sql(approved) == []
                send("Yes, run it", expect="Reviewed shared preview assignment-preview | started")
                status("assignment-preview", 0)
                assert sql(approved) == []
                send("Show the resulting exact Assignment review privately.",
                     [dict(action="review_steps", id="assignment-preview")],
                     "Director-only exact review")
                assert sql(approved) == []
                send("Yes, run it", expect="Reviewed clean-room action reviewed-1 | started")
                status("reviewed-1", 0)
                assert sql(approved) == [(4820,)]
                assert sql("SELECT id FROM executions") == []
            elif default_catalog:
                expiry = int(time.time()) + 1800
                before = sql("SELECT cell, exact_review FROM director_oci_approvals ORDER BY cell")
                executions = sql("SELECT id FROM executions")
                assert not any(cell == "Other" for cell, _ in before)
                plan("Preview the shared Hangar Debian Stable Slim catalog for Program Synthetic, "
                     f"Cell Other, expiring at {expiry}. Do not approve or launch it yet.",
                     [action("default-preview", "oci-default-catalog-preview", "Synthetic", "Other", expiry)],
                     start=["default-preview"], catalog=True)
                status("default-preview", 0)
                assert before == sql("SELECT cell, exact_review FROM director_oci_approvals ORDER BY cell")
                send("Show the exact Debian Stable Slim review privately.",
                     [dict(action="review_steps", review_steps=["default-preview"])],
                     "Director-only exact review")
                assert before == sql("SELECT cell, exact_review FROM director_oci_approvals ORDER BY cell")
                assert b"default_checked_installation" in console.output
                send("Yes, run it", expect="Reviewed clean-room action reviewed-1 | started")
                status("reviewed-1", 0)
                [(approved,)] = sql("SELECT exact_review FROM director_oci_approvals WHERE cell='Other'")
                assert json.loads(approved)["cell"] == "Other"
                assert json.loads(approved)["manifest"] == read("catalog.review")["manifest"]
                assert executions == sql("SELECT id FROM executions")
            elif local_recipient:
                send(f"Prepare the shared Hangar offline recipient preview for Assignment {local_assignment}, "
                     f"using exact draft {local_recipient}. Preview only.", [
                    dict(action="catalog"),
                    dict(action="do", operation=dict(command="propose_repository_local_preview",
                         assignment=local_assignment, path=str(local_recipient))),
                ], "Review fingerprint")
                send("Yes, run it", [dict(action="start", id="offline-preview")])
                status("offline-preview", 0)
                before = sql("SELECT execution,phase FROM repository_local_disclosures ORDER BY execution,phase")
                send("Show the exact completed offline recipient preview privately.",
                     [dict(action="review_steps", review_steps=["offline-preview"])],
                     "Director-only exact review")
                wait_new("synthetic-native-local-observation-v1", 0)
                assert sql("SELECT execution,phase FROM repository_local_disclosures ORDER BY execution,phase")==before
                assert b"Reviewed clean-room action reviewed-1 | started" not in console.output
                if confirm_recipient:
                    assert sql("SELECT id FROM executions WHERE assignment=?", local_assignment)==[]
                    send("Yes, run it", expect="Reviewed clean-room action reviewed-1 | started")
                    deadline = time.monotonic() + 560
                    while (not errors and console.child.poll() is None and time.monotonic() < deadline
                           and not any(event["action"]=="reviewed-1" for event in watched)):
                        time.sleep(.05)
                    assert not errors, errors
                    assert any(event["action"]=="reviewed-1" and event["exit"]==0 for event in watched), watched
                    assert sql("""SELECT d.phase,d.input_tokens IS NOT NULL FROM repository_local_disclosures d
                                  JOIN executions e ON e.id=d.execution WHERE e.assignment=? ORDER BY d.phase""",
                               local_assignment)==[(1,1),(2,1)]
            elif claude_oci:
                pin = hashlib.sha256((baseline / "Build.review").read_bytes()).hexdigest()
                plan(f"Prepare the signed-out Claude rehearsal in the shared OCI Hangar for Assignment 4301,"
                     f" using exact image review {pin}. Preview only.",
                     [action("claude-preview", "claude-oci-preview", 4301, pin)],
                     start=["claude-preview"], catalog=True)
                status("claude-preview", 0)
                assert sql("SELECT count(*) FROM director_contractor_oci")==[(0,)]
                send("Show the exact Claude OCI preview privately for review.",
                     [dict(action="review_steps", review_steps=["claude-preview"])],
                     "Director-only exact review")
                assert sql("SELECT count(*) FROM director_contractor_oci")==[(0,)]
                assert sql("SELECT count(*) FROM executions")==[(0,)]
                assert b"AREA51 signed-out Claude OCI review v1" in console.output
                send("Yes, run it", expect="Reviewed clean-room action reviewed-1 | started")
                status("reviewed-1", 0)
                assert sql("SELECT assignment FROM director_contractor_oci")==[(4301,)]
                assert sql("SELECT count(*) FROM executions")==[(0,)]
                plan(f"Run reviewed signed-out Claude OCI Assignment 4301 under exact image review {pin}.",
                     [action("claude-run", "claude-oci-run", 4301, pin)], start=["claude-run"])
                status("claude-run", 0)
                assert sql("SELECT outcome FROM director_execution_runs")==[("completed",)]
                assert sql("SELECT requester,state FROM hangar_environment_requests")==[("worker","applied")]
            else:
                if packaged:
                    # The recipe's contents are private. The assistant names
                    # only the file and the exact, Director-selected parent.
                    deb_root = root / "deb"
                    for dir_name in ("DEBIAN", "usr/share/area51-director-fixture"):
                        (deb_root / dir_name).mkdir(parents=True, mode=0o755)
                    (deb_root / "DEBIAN").chmod(0o755)
                    (deb_root / "DEBIAN" / "control").write_text(
                        "Package: area51-director-fixture\nVersion: 1.0-1\n"
                        "Architecture: all\nMaintainer: AREA51 synthetic fixture\n"
                        "Description: Inert package for the Director workflow smoke\n")
                    (deb_root / "usr/share/area51-director-fixture/marker").write_text(
                        "AREA51 inert Director package\n")
                    archive = root / "fixture.deb"
                    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(deb_root),
                                    str(archive)], check=True, capture_output=True)
                    recipe = write("package.json", dict(reason="package-recipe-director-only-canary",
                        archives=[dict(path=str(archive), sha256=hashlib.sha256(archive.read_bytes()).hexdigest())]))
                    prior = hashlib.sha256((baseline / "catalog.review").read_bytes()).hexdigest()
                    previous_runs = sql("SELECT count(*) FROM executions")
                    plan(f"Preview my shared Hangar package recipe {recipe} against the exact parent review {prior}.",
                         [action("pkg-preview", "oci-package-preview", "Synthetic", "Research", prior, recipe)],
                         [recipe], ["pkg-preview"], catalog=True)
                    status("pkg-preview", 0)
                    builds = state / "oci-package-build-v1"
                    assert not builds.exists()
                    complete_review(["pkg-preview"])
                    (prepared,) = [p for p in builds.iterdir() if p.is_dir()]
                    prepared_receipt = json.loads((prepared / "receipt.json").read_bytes())
                    assert prepared_receipt["launch_authorized"] is False
                    assert sql("SELECT count(*) FROM executions") == previous_runs
                    expiry = min(int(time.time()) + 1200, read("catalog.review")["expires_at"])
                    plan(f"Preview the shared Hangar catalog admission for the exact preparation {prepared.name} until {expiry}.",
                         [action("pkg-catalog", "oci-package-catalog-preview", "Synthetic", "Research", prepared.name, expiry)],
                         start=["pkg-catalog"])
                    complete_review(["pkg-catalog"])
                    (catalog,), = sql("""SELECT hex(review_sha256) FROM director_oci_approvals
                                         WHERE json_extract(CAST(exact_review AS TEXT),'$.package.preparation')=?""",
                                      prepared.name)
                    research["oci_catalog_review"] = catalog.lower()
                    research_draft = write("research.json", research)
                if not resume_oracles:
                    if not resume_inline:
                        if elf:
                            if inline_playbook:
                                inline("Privately draft the scoped Research Assignment for the admitted synthetic input.",
                                       "propose_assignment_preview", "assignment-preview", research)
                            else:
                                plan(f"Plan a synthetic clean-room exercise through our shared Hangar. Have a Research Operative "
                                     f"use the reviewed analysis profile on the admitted ELF, hand off only its derived behavior "
                                     f"specification, and verify independently. Begin with this draft {research_draft}.",
                                     [action("research-preview", "assignment-preview", research_draft)],
                                     [research_draft], ["research-preview"], catalog=True)
                        else:
                            plan(f"Plan a synthetic clean-room exercise through our shared Hangar. The goal is to learn the fixture's table, "
                                 f"pass only the spec to Implementation, and independently verify it. Begin with this reference {binary_input} "
                                 f"and the draft {research_draft}. Prepare only the first reviewed stage.",
                                 [action("publish-reference", "source-publish-opaque", "Synthetic", "Research", binary_input),
                                  action("research-preview", "assignment-preview", research_draft, after=("publish-reference",))],
                                 [str(binary_input), research_draft], ["publish-reference"], catalog=True)
                            status("publish-reference", 0)
                            send("Start the ready Research preview.", [dict(action="start", id="research-preview")])
                        complete_review(["assignment-preview" if inline_playbook else "research-preview"])
                        if inline_playbook:
                            run_local(4100, inline_playbook["turn_seconds"])
                            assert sql("""SELECT phase FROM repository_local_disclosures d
                                          JOIN executions e ON e.id=d.execution WHERE e.assignment=4100
                                          ORDER BY phase""") == [(1,), (2,)]
                        else:
                            plan("Run the approved shared observation for Assignment 4100.",
                                 [action("research-run", "repository-observation-fixture", 4100)], start=["research-run"])
                            status("research-run", 0)
                        producer, = sql("SELECT id FROM executions WHERE assignment=4100")[0]
                        if packaged:
                            (selection,), = sql("SELECT selection FROM hangar_environment_requests WHERE execution=? AND requester='worker'", producer)
                            binding = json.loads(selection)
                            assert bytes(binding["base"]).hex() == prepared_receipt["disk_sha256"]
                            assert bytes(binding["objects"][0]["digest"]).hex() == prepared_receipt["disk_sha256"]

                        recipient_steps = [action(f"recipient-{ident}", "assignment-preview", path)
                                           for ident, path in zip((4101, 4102, 4103), recipient_drafts)]
                        plan("Prepare these fresh recipient Assignment previews for the shared workflow. Exact drafts " +
                             " ".join(recipient_drafts), recipient_steps, recipient_drafts,
                             [step["id"] for step in recipient_steps])
                        complete_review([step["id"] for step in recipient_steps])
                    else:
                        assert inline_playbook and elf and not packaged
                        (producer,), = sql("""SELECT e.id FROM executions e
                                             JOIN completed_artifacts a ON a.execution=e.id
                                             WHERE e.assignment=4100""")
                        assert sql("SELECT phase FROM repository_local_disclosures WHERE execution=? ORDER BY phase",
                                   producer) == [(1,), (2,)]
                        assert sql("SELECT assignment FROM repository_assignment_approvals WHERE assignment BETWEEN 4101 AND 4103 ORDER BY assignment") == [(4101,),(4102,),(4103,)]
                        assert sql("SELECT id FROM repository_clearance_reviews WHERE recipient_assignment=4101") == []
                    if inline_playbook:
                        (spec_bytes,), = sql("SELECT contents FROM completed_artifacts JOIN artifact_objects USING(digest) WHERE execution=?", producer)
                        assert b"Process exit status: 77" in spec_bytes
                        assert b"opaque-elf-never-model-visible" not in spec_bytes
                        selector = dict(source_execution=producer, recipient_assignment=4101, first_line=1,
                                        line_count=len(spec_bytes.splitlines()), purpose="Only the derived behavioral specification",
                                        expires_at=int(time.time())+540)
                        inline(f"Privately preview my spec-only Clearance from execution {producer} to Assignment 4101.",
                               "propose_repository_clearance_preview", "repository-clearance-preview", selector)
                        assert sql("SELECT id FROM repository_clearance_reviews WHERE recipient_assignment=4101") == []
                        complete_review(["repository-clearance-preview"])
                    else:
                        delivery = write("delivery.json", dict(source_execution=producer, recipient_assignment=4101,
                            first_line=1, line_count=4 if elf else 6, purpose="Only the derived behavioral specification",
                            expires_at=int(time.time()) + 400))
                        plan(f"Preview the spec-only guest delivery from {delivery}.",
                             [action("delivery-preview", "repository-clearance-preview", delivery)], [delivery],
                             ["delivery-preview"])
                        complete_review(["delivery-preview"])
                    clearance, = sql("SELECT id FROM repository_clearance_reviews WHERE recipient_assignment=4101")[0]
                    plan(f"Run the approved guest-only delivery {clearance} to Assignment 4101.",
                         [action("deliver", "repository-clearance-check", 4101, clearance)], start=["deliver"])
                    status("deliver", 0)

                    reviews = [action(f"release-{ident}", "implementation-release-preview", clearance, ident)
                               for ident in (4102, 4103)]
                    plan(f"Preview separate spec-only releases from Clearance {clearance} to Assignments 4102 and 4103.",
                         reviews, start=[step["id"] for step in reviews])
                    complete_review([step["id"] for step in reviews])
                    for label, ident, flags in (("good", 4102, []), ("bad", 4103, ["--mismatch"])):
                        if inline_playbook and label == "good":
                            run_local(ident, inline_playbook["turn_seconds"], selector["expires_at"])
                            continue
                        plan(f"Run the reviewed {label} synthetic implementation Assignment {ident}.",
                             [action(f"{label}-implement", "repository-implementation-fixture", ident, *flags)],
                             start=[f"{label}-implement"])
                        status(f"{label}-implement", 0)

                else:
                    assert inline_playbook and elf and not packaged
                    assert sql("SELECT assignment FROM repository_implementation_attempts ORDER BY assignment") == [(4102,), (4103,)]
                    assert sql("SELECT outcome FROM repository_assembly_oracle_results") == []

                drafts = []
                for label, ident in (("good", 4102), ("bad", 4103)):
                    build, = sql("SELECT execution FROM repository_implementation_attempts WHERE assignment=?", ident)[0]
                    assert sql("SELECT cell FROM artifact_cell_restrictions WHERE execution=? ORDER BY cell",
                               build)==[("Implementation",), ("Research",)]
                    assert sql("SELECT count(*) FROM repository_opaque_disclosures WHERE execution=?",build)==[(0,)]
                    if inline_playbook and label == "good":
                        assert sql("SELECT phase FROM repository_local_disclosures WHERE execution=?",build)==[(1,)]
                        assert sql("SELECT count(*) FROM inference_requests WHERE execution=?",build)==[(0,)]
                    expected = b"" if elf else b"199\n"
                    drafts.append(write(f"{label}-oracle.json", dict(program="Synthetic", nonce=f"{ident:032x}",
                        expires_at=int(time.time())+400, entry="src/fixture.rs",
                        inputs=[dict(path="src/fixture.rs", execution=build)],
                        oracle=dict(argv=[] if elf else ["4"],stdin=[],expected_stdout_bytes=len(expected),
                                    expected_stdout_sha256=hashlib.sha256(expected).hexdigest(), expected_exit=77 if elf else 0))))
                plan("Preview my independent Assembly cases " + " ".join(drafts),
                     [action(f"{label}-verify-preview","repository-assembly-preview",path)
                      for label,path in zip(("good","bad"),drafts)], drafts,
                     ["good-verify-preview","bad-verify-preview"])
                complete_review(["good-verify-preview", "bad-verify-preview"])
                for label, path, expected in zip(("good", "bad"), drafts, (0, 1)):
                    # Parallel approvals need not finish in draft order.
                    nonce = bytes.fromhex(json.loads(Path(path).read_bytes())["nonce"])
                    (approval,), = sql("SELECT id FROM repository_assembly_approvals WHERE nonce=?", nonce)
                    plan(f"Run the exact reviewed independent check {approval} for {path}.",
                        [action(f"{label}-oracle","repository-assembly-run",path,approval)], [path],
                        [f"{label}-oracle"])
                    status(f"{label}-oracle", expected)
                assert sql("SELECT outcome FROM repository_assembly_oracle_results ORDER BY run")[-2:] == [
                    ("oracle-pass",), ("oracle-mismatch",)]
        finally:
            (root / "console.log").write_bytes(console.output)
            (root / "events.json").write_text(json.dumps(watched,indent=2))
            console.close()
            server.shutdown()
            thread.join(timeout=5)
    assert not errors, errors
    fixture_name = "signed-out Claude OCI" if claude_oci else "packaged synthetic ELF clean-room" if packaged else "synthetic ELF clean-room" if elf else "synthetic clean-room"
    if inline_playbook:
        print("PASS installed Director inline recipient and Clearance with real offline Research and Implementation, and independent Assembly verdicts.")
    elif inline_assignment:
        print("PASS Director chat authored and privately reviewed an inline Assignment, approved only after exact confirmation, and started no worker.")
    elif default_catalog:
        print("PASS Director chat reviewed the exact checked default privately and approved it only after human confirmation, without starting a worker.")
    elif local_recipient:
        print("PASS Director chat proposed the offline recipient and displayed its private exact review"
              + (", then the exact human confirmation launched the reviewed worker." if confirm_recipient
                 else " without starting a worker."))
    else:
        print(f"PASS Director chat planned, privately reviewed, and executed the {fixture_name} workflow.")


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[4] in ("--inline-playbook", "--resume-inline-clearance", "--resume-inline-oracles"):
        smoke(*[Path(arg).resolve() for arg in sys.argv[1:4]], elf=True,
              inline_playbook=json.loads(Path(sys.argv[5]).read_bytes()),
              resume_inline=sys.argv[4]=="--resume-inline-clearance",
              resume_oracles=sys.argv[4]=="--resume-inline-oracles")
        raise SystemExit(0)
    if len(sys.argv) == 4 and sys.argv[2] == "--inline-assignment":
        smoke(Path(sys.argv[1]).resolve(), None, Path(sys.argv[3]).resolve(), inline_assignment=True)
        raise SystemExit(0)
    if len(sys.argv) in (6, 7) and sys.argv[4] in ("--local-recipient-preview", "--local-recipient-confirm"):
        smoke(*[Path(arg).resolve() for arg in sys.argv[1:4]],
              elf=True, local_recipient=Path(sys.argv[5]).resolve(),
              local_assignment=int(sys.argv[6]) if len(sys.argv) == 7 else 7310,
              confirm_recipient=sys.argv[4]=="--local-recipient-confirm")
        raise SystemExit(0)
    if len(sys.argv) not in (4, 5) or (len(sys.argv) == 5 and sys.argv[4] not in ("--claude-oci", "--elf", "--elf-packaged", "--default-catalog")):
        raise SystemExit("usage: smoke-director-shared-hangar.py INSTALLED_AREA51 OCI_SMOKE_DIR NEW_OUTPUT [--claude-oci|--elf|--elf-packaged|--default-catalog]")
    smoke(*[Path(arg).resolve() for arg in sys.argv[1:4]],
          claude_oci="--claude-oci" in sys.argv[4:], elf=any(flag in sys.argv[4:] for flag in ("--elf", "--elf-packaged")),
          packaged="--elf-packaged" in sys.argv[4:], default_catalog="--default-catalog" in sys.argv[4:])
