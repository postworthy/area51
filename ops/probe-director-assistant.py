"""Smoke the Director assistant with an isolated synthetic loopback endpoint."""

import codecs
import importlib.util
import json
import os
import re
import select
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
import unicodedata

spec = importlib.util.spec_from_file_location(
    "director_ui_probe", Path(__file__).with_name("probe-director-ui.py")
)
ui = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(ui)

AI_PROMPT = b"director[ai]> "



class HudScreen:
    """Read the displayed PTY grid rather than assuming ANSI diffs contain whole lines."""

    def __init__(self, master):
        self.master = master
        self.decoder = codecs.getincrementaldecoder("utf-8")()
        self.raw = bytearray()
        self.row = self.col = 0
        self.grid = [[" "] * 115 for _ in range(32)]
        self.pending = ""

    def receive(self, marker):
        end = time.monotonic() + 8
        while marker not in "\n".join("".join(row) for row in self.grid):
            self.read(end)
        return self.raw

    def wait_until_hidden(self, marker):
        end = time.monotonic() + 8
        while any(marker in "".join(row) for row in self.grid):
            self.read(end)

    def composer(self, marker):
        end = time.monotonic() + 8
        while marker not in "".join(self.grid[-2]):
            self.read(end)

    def click(self, marker):
        self.receive(marker)
        for y, row in enumerate(self.grid, start=1):
            x = "".join(row).find(marker) + 1
            if x:
                os.write(self.master, f"\x1b[<0;{x};{y}M\x1b[<0;{x};{y}m".encode())
                return
        raise AssertionError("Click target is missing")

    def read(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([self.master], [], [], remaining)[0]:
            raise AssertionError("HUD screen did not reach expected state: " + "\n".join("".join(row) for row in self.grid))
        data = os.read(self.master, 16384)
        self.raw.extend(data)
        self.pending += self.decoder.decode(data)
        idx = 0
        while idx < len(self.pending):
            char = self.pending[idx]
            if char == "\x1b":
                if idx + 1 >= len(self.pending):
                    break
                if self.pending[idx + 1] != "[":
                    raise AssertionError("Unexpected terminal escape in synthetic HUD")
                seq = re.match(r"\x1b\[([0-?]*)([ -/]*)([@-~])", self.pending[idx:])
                if not seq:
                    break
                params, _, command = seq.groups()
                if command in "Hf":
                    coords = (params or "1;1").split(";")
                    self.row = int(coords[0] or 1) - 1
                    self.col = int(coords[1] or 1) - 1 if len(coords) > 1 else 0
                elif command == "J" and params == "2":
                    self.grid = [[" "] * 115 for _ in range(32)]
                elif command == "h" and params == "?1049":
                    self.grid = [[" "] * 115 for _ in range(32)]
                    self.row = self.col = 0
                elif command == "K" and params in ("", "0"):
                    self.grid[self.row][self.col:] = [" "] * (115 - self.col)
                idx += len(seq[0])
                continue
            idx += 1
            if char == "\r":
                self.col = 0
            elif char == "\n":
                self.row += 1
            elif not unicodedata.category(char).startswith("C") and self.row < 32 and self.col < 115:
                self.grid[self.row][self.col] = char
                self.col += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        self.pending = self.pending[idx:]


def wait_for_event(path, prefix, count, screen):
    end = time.monotonic() + 8
    while sum(line.startswith(prefix) for line in path.read_text().splitlines()) < count:
        screen.read(end)


def close_hud(master, screen, process):
    os.write(master, b"\x03")
    end = time.monotonic() + 5
    while b"\x1b[?1049l" not in screen.raw:
        screen.read(end)
    assert b"\x1b[?1006l" in screen.raw
    assert process.wait(timeout=5) == 0


def smoke(binary, state, server, calls):
    canary = "private-director-" + secrets.token_hex(12)
    name = "Assistant fixture"

    def run(*args, **kwargs):
        subprocess.run([binary, *args], check=True, stdout=subprocess.DEVNULL, **kwargs)

    run("init", state)
    run("program", "create", state, name)
    run("mission", "record", state, name, "0", input=canary.encode())

    # Synthetic clients only. Do not inspect or use a real account during the probe.
    clients = state.parent / "clients"
    clients.mkdir()
    events = state.parent / "cli-events"
    claude_off = state.parent / "claude-off"
    claude_other = state.parent / "claude-other"
    fixture_env = {
        **os.environ,
        "PATH": str(clients),
        "HOME": str(state.parent),
        "TERM": "xterm-256color",
        "A51_FIXTURE_EVENTS": str(events),
        "A51_FIXTURE_CLAUDE_OFF": str(claude_off),
        "A51_FIXTURE_CLAUDE_OTHER": str(claude_other),
        "OPENAI_API_KEY": "synthetic-native-openai-key",
        "ANTHROPIC_API_KEY": "synthetic-native-anthropic-key",
        "OPENROUTER_API_KEY": "synthetic-native-openrouter-key",
    }
    fixture_env.pop("NO_COLOR", None)
    fixture = r'''
import json
import os
from pathlib import Path
import sys

assert not any(key in os.environ for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"))
client = Path(sys.argv[0]).name
args = sys.argv[1:]
events = Path(os.environ["A51_FIXTURE_EVENTS"])
def event(line):
    with events.open("a", encoding="utf-8") as out:
        print(line, file=out)
def emit(message):
    print(json.dumps(message), flush=True)

if args == ["login", "status"] and client == "codex":
    event("codex-status")
    print("Logged in using ChatGPT", file=sys.stderr)
    sys.exit(0)
if args == ["auth", "status"] and client == "claude":
    event("claude-status")
    if Path(os.environ["A51_FIXTURE_CLAUDE_OFF"]).exists():
        sys.exit(1)
    email = "changed-account@example.test" if Path(os.environ["A51_FIXTURE_CLAUDE_OTHER"]).exists() else "must-not-render@example.test"
    emit({"loggedIn": True, "authMethod": "claude.ai", "email": email})
    sys.exit(0)
assert not any(os.isatty(i) for i in range(3))
assert not list(Path.cwd().iterdir())

if client == "codex":
    assert args[:2] == ["app-server", "--stdio"], args
    disabled = "mcp_servers.fixture.enabled=false" in args
    for line in sys.stdin:
        request = json.loads(line)
        method = request["method"]
        p = request.get("params", {})
        if method == "initialized":
            continue
        if method == "initialize":
            assert p["capabilities"]["experimentalApi"]
            result = {}
        elif method == "config/read":
            features = {key: False for key in ["shell_tool", "apps", "hooks", "memories", "multi_agent", "multi_agent_v2", "remote_plugin"]}
            result = {"config": {"mcp_servers": {"fixture":{"enabled":not disabled}}, "web_search":"disabled", "features":features}}
        elif method == "account/read":
            assert p["refreshToken"] is False
            result = {"userId":"private-account-fixture","account":{"type":"chatgpt","workspaceName":"private-workspace-fixture"}}
        elif method == "thread/start":
            assert disabled and p["ephemeral"] and p["environments"] == [] and p["dynamicTools"] == []
            event("codex-guide:" + json.dumps(p["baseInstructions"]))
            result = {"thread":{"id":"thread","ephemeral":True,"environments":[]},"instructionSources":[],"modelProvider":"openai","approvalPolicy":"never","sandbox":{"type":"readOnly","networkAccess":False}}
        elif method == "mcpServerStatus/list":
            result = {"data":[{"runtimeStatus":"disabled","tools":{}}],"nextCursor":None}
        elif method == "turn/start":
            assert disabled and p["environments"] == []
            event("codex-prompt:" + json.dumps(p["input"][0]["text"]))
            emit({"id": request["id"], "result":{"turn":{"id":"turn"}}})
            emit({"method":"item/completed","params":{"threadId":"thread","turnId":"turn","item":{"id":"submitted","type":"userMessage","content":p["input"]}}})
            emit({"method":"item/agentMessage/delta","params":{"threadId":"thread","turnId":"turn","itemId":"x","delta":"CODEX IN-HUD "}})
            emit({"method":"item/agentMessage/delta","params":{"threadId":"thread","turnId":"turn","itemId":"x","delta":"REPLY"}})
            emit({"method":"turn/completed","params":{"threadId":"thread","turn":{"id":"turn","status":"completed"}}})
            continue
        else:
            raise AssertionError(request)
        emit({"id": request["id"], "result": result})
else:
    assert "--print" in args and "--no-session-persistence" in args and "--restricted" in args
    assert args[args.index("--tools")+1] == "" and args[args.index("--disallowedTools")+1] == "*"
    assert "--strict-mcp-config" in args and "--include-partial-messages" in args
    event("claude-guide:" + json.dumps(args[args.index("--system-prompt")+1]))
    event("claude-prompt:" + json.dumps(sys.stdin.read()))
    emit({"type":"system","subtype":"init","tools":[],"mcp_servers":[]})
    emit({"type":"stream_event","event":{"delta":{"type":"text_delta","text":"CLAUDE IN-HUD REPLY"}}})
    emit({"type":"result","subtype":"success","is_error":False,"result":"CLAUDE IN-HUD REPLY"})
'''
    for name_on_path in ("codex", "claude"):
        executable = clients / name_on_path
        executable.write_text(f"#!{sys.executable}\n{fixture}")
        executable.chmod(0o700)

    with ui.terminal([binary, "director", "console", "--plain", state], env=fixture_env) as (master, process):
        def cmd(line, prompt=AI_PROMPT):
            os.write(master, line.encode() + b"\n")
            return ui.receive(master, prompt)

        ui.receive(master, ui.PROMPT)
        status = cmd("/ai", ui.PROMPT)
        ui.require(status, b"Assistant is off")
        ui.require(status, b"/ai use codex")
        ui.require(status, b"/ai use claude")
        assert b"must-not-render" not in status
        assert events.read_text().splitlines() == ["codex-status", "claude-status"]
        ui.require(cmd("/ai local fixture 192.0.2.1:11434", ui.PROMPT), b"must be loopback")
        ui.require(cmd(f"/ai local fixture 127.0.0.1:{server.server_port}"), b"Assistant enabled")
        ui.require(cmd(f"/mission {name}"), canary.encode())
        ui.require(cmd("/programs"), name.encode())
        assert not calls

        out = cmd("Propose a small test.")
        ui.require(out, b"fixture response")
        assert b"\x1b" not in out
        draft = state.parent / "draft.txt"
        ui.require(cmd(f"/ai-save {draft}"), b"contains control characters")
        assert not draft.exists()
        ui.require(cmd("/ask show a second test"), b"fixture response")
        os.write(master, b"/ai-paste\n")
        ui.receive(master, b"/cancel to discard.")
        ui.require(cmd("/approve synthetic\nline two\n/end"), b"fixture response")
        os.write(master, b"/ai-paste\n")
        ui.receive(master, b"/cancel to discard.")
        cmd("do not send this\n/cancel")

        ui.require(cmd("/ai clear"), b"Local conversation cleared")
        ui.require(cmd("fresh question"), b"fixture response")
        ui.require(cmd(f"/ai-save {draft}"), b"Saved assistant reply")
        assert draft.read_text() == "fixture response"
        assert draft.stat().st_mode & 0o777 == 0o600
        ui.require(cmd(f"/ai-save {draft}"), b"File exists")
        ui.require(cmd("/ai off", ui.PROMPT), b"Assistant disconnected")
        cmd("ordinary text without an assistant", ui.PROMPT)
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0

    assert len(calls) == 4, calls
    for path, headers, body in calls:
        assert path == "/v1/chat/completions"
        assert "authorization" not in headers and "x-api-key" not in headers
        assert body["model"] == "fixture" and body["stream"] is True
        serialized = json.dumps(body)
        assert name not in serialized and canary not in serialized
        assert "do not send this" not in serialized
    messages = [body["messages"][1:] for _, _, body in calls]
    assert messages[0] == [{"role": "user", "content": "Propose a small test."}]
    assert [m["role"] for m in messages[1]] == ["user", "assistant", "user"]
    assert messages[2][-1]["content"] == "/approve synthetic\nline two\n"
    assert messages[3] == [{"role": "user", "content": "fresh question"}]

    calls.clear()
    completed = server.release_reply
    draft = b"qqqqqqqqqq"
    with ui.terminal(
        [binary],
        size=(32, 115),
        env=fixture_env,
    ) as (master, process):
        screen = HudScreen(master)
        first = screen.receive("PRIVATE CONSOLE")
        ui.require(first, b"\x1b[?1049h")
        ui.require(first, b"\x1b[?1006h")
        screen.receive("ENTER send")
        screen.receive("▀")
        assert b"AREA51" not in screen.raw
        assert b"SIGNAL ARRAY" not in screen.raw and b"DIRECTOR FLIGHT DECK" not in screen.raw
        assert b"TRANSMISSION LOG" not in screen.raw and b"Click the alien" not in screen.raw
        assert not "".join(screen.grid[0]).strip()
        assert all(row[0] != "│" and row[-1] != "│" for row in screen.grid)
        deadline = time.monotonic() + 5
        while not (idle := re.search(rb"\x1b\[38;2;(21;58;47|22;69;65)[;m]", screen.raw)):
            screen.read(deadline)
        animation_start = len(screen.raw)
        screen.click("▀")
        if idle[1] == b"21;58;47":
            logo = "alien"
            motion = rb"7;23;27|19;37;36|12;20;25"
            final = rb"21;58;47"
        else:
            logo = "wordmark"
            motion = rb"84;65;31"
            final = rb"71;56;28"
        # Foreground colors from a moving frame and the final displayed art.
        deadline = time.monotonic() + 7
        while not re.search(rb"\x1b\[38;2;(?:" + motion + rb")[;m]", screen.raw[animation_start:]):
            screen.read(deadline)
        while not re.search(rb"\x1b\[38;2;" + final + rb"[;m]", screen.raw[animation_start:]):
            screen.read(deadline)
        print(f"PASS startup {logo} click animation")
        os.write(master, f"/mission {name}\r".encode())
        screen.receive(canary)
        os.write(master, f"/ai local fixture 127.0.0.1:{server.server_port}\r".encode())
        screen.receive("Type a message or /command")
        assert b"MESSAGE ASSISTANT" not in screen.raw
        os.write(master, b"/status\r")
        screen.receive("DIRECTOR STATUS [collapsed]")
        assert b"Protected operation disabled" not in screen.raw
        screen.click("DIRECTOR STATUS [collapsed]")
        screen.receive("DIRECTOR STATUS [expanded]")
        screen.receive("Assistant: local / fixture")
        screen.receive("Protected operation disabled")
        screen.click("DIRECTOR STATUS [expanded]")
        screen.receive("DIRECTOR STATUS [collapsed]")
        assert not calls
        os.write(master, b"/ai thinking on\r")
        screen.receive("Requesting thinking on this route.")
        screen.receive("ENTER send")
        assert not calls
        os.write(master, b"\x1b[200~/ask hud streamed prompt\n\tfixture indentation\x1b[201~")
        screen.receive("fixture indentation")
        assert not calls
        os.write(master, b"\r")
        screen.receive("Waiting for model")
        spinner = time.monotonic() + 5
        while sum(glyph.encode() in screen.raw for glyph in ("◐", "◓", "◑", "◒")) < 2:
            screen.read(spinner)
        server.release_thinking.set()
        screen.receive("THINKING [collapsed]")
        screen.receive("Receiving thinking")
        assert b"fixture thinking canary" not in screen.raw
        screen.click("THINKING [collapsed]")
        screen.receive("THINKING [expanded]")
        screen.receive("fixture thinking canary")
        screen.click("THINKING [expanded]")
        screen.receive("THINKING [collapsed]")
        os.write(master, b"\x1bOQ")
        screen.receive("THINKING [expanded]")
        screen.receive("fixture thinking canary")
        os.write(master, b"\x1bOQ")
        screen.receive("THINKING [collapsed]")
        server.release_first_answer.set()
        screen.receive("^^^^^^^^^^")
        screen.receive("Streaming reply")
        screen.receive("I’m a coding assistant.")
        assert b"\\u{2019}" not in screen.raw
        os.write(master, draft)
        screen.receive(draft.decode())
        assert not any(canary in "".join(row) for row in screen.grid)
        os.write(master, b"\x1b[<64;20;12M" * 24)
        screen.receive(canary)
        old_row = next(i for i, row in enumerate(screen.grid) if canary in "".join(row))
        completed.set()
        screen.receive("ENTER send")
        assert canary in "".join(screen.grid[old_row])
        assert not any("ZZZ_END_ZZZ" in "".join(row) for row in screen.grid)
        screen.composer(draft.decode())
        os.write(master, b"\x1b[<65;20;12M" * 48)
        screen.receive("ZZZ_END_ZZZ")
        screen.composer(draft.decode())
        assert all(
            "fixture thinking canary" not in chat.read_text()
            for chat in state.glob("assistant-chat-*.json")
        )
        os.write(master, b"\x1b")
        screen.receive("Type a message")
        os.write(master, b"\x1bOP")
        screen.receive("F1 / FIELD GUIDE")
        os.write(master, b"\x1bOP")
        screen.wait_until_hidden("F1 / FIELD GUIDE")
        os.write(master, b"/ai\r")
        screen.receive("Detected local CLI sign-ins")
        screen.receive("/ai use codex")
        screen.receive("/ai use claude")
        assert b"must-not-render" not in screen.raw
        assert "codex-prompt:" not in events.read_text()
        claude_off.touch()
        os.write(master, b"/ai use claude\r")
        screen.receive("The CLI or reported sign-in changed.")
        os.write(master, b"/ai use codex\r")
        screen.receive("Codex / ChatGPT")
        os.write(master, b"codex first question\r")
        screen.receive("CODEX IN-HUD REPLY")
        screen.receive("ENTER send")
        os.write(master, b"codex follow-up\r")
        screen.receive("codex follow-up")
        wait_for_event(events, "codex-prompt:", 2, screen)
        screen.receive("ENTER send")
        claude_off.unlink()
        os.write(master, b"/ai use claude\r")
        screen.receive("Claude Code / Claude account")
        os.write(master, b"claude first question\r")
        screen.receive("CLAUDE IN-HUD REPLY")
        assert b"\x1b[?1049l" not in screen.raw
        recorded = events.read_text().splitlines()
        cp = [json.loads(line.split(":", 1)[1]) for line in recorded if line.startswith("codex-prompt:")]
        ap = [json.loads(line.split(":", 1)[1]) for line in recorded if line.startswith("claude-prompt:")]
        assert cp[0] == "codex first question"
        assert "codex first question" in cp[1] and "CODEX IN-HUD REPLY" in cp[1]
        assert ap == ["claude first question"]
        assert "private-account-fixture" not in screen.raw.decode(errors="replace")
        assert "private-workspace-fixture" not in screen.raw.decode(errors="replace")
        assert canary not in events.read_text() and name not in events.read_text()
        guides = [line for line in recorded if "-guide:" in line]
        assert len(guides) == 3 and all(
            "cannot verify them in this session" in line and "area51 contractor import" not in line
            for line in guides
        )
        assert len(calls) == 1
        os.write(master, b"\x03")
        end = time.monotonic() + 5
        while b"\x1b[?1049l" not in screen.raw:
            screen.read(end)
        assert process.wait(timeout=5) == 0

    preference = state / "assistant-preference.json"
    stored = preference.read_text()
    assert preference.stat().st_mode & 0o777 == 0o600
    assert "use claude" in stored
    assert all(secret not in stored for secret in ("must-not-render", "first question", "synthetic-native-", canary))

    # A signed-in but different account must not be silently substituted.
    claude_other.touch()
    with ui.terminal([binary], size=(32, 115), env=fixture_env) as (master, process):
        screen = HudScreen(master)
        screen.receive("AI mode was not resumed")
        screen.receive("PRIVATE CONSOLE")
        close_hud(master, screen, process)
    claude_other.unlink()

    with ui.terminal([binary], size=(32, 115), env=fixture_env) as (master, process):
        screen = HudScreen(master)
        screen.receive("Resumed AI mode")
        screen.receive("Type a message or /command")
        os.write(master, b"fresh prompt after restart\r")
        screen.receive("CLAUDE IN-HUD REPLY")
        screen.receive("ENTER send")
        recorded = events.read_text().splitlines()
        assert json.loads([line for line in recorded if line.startswith("claude-prompt:")][-1].split(":", 1)[1]) == "fresh prompt after restart"
        os.write(master, b"/ai off\r")
        screen.receive("Assistant disconnected")
        screen.receive("PRIVATE CONSOLE")
        close_hud(master, screen, process)

    assert not preference.exists()
    with ui.terminal([binary], size=(32, 115), env=fixture_env) as (master, process):
        screen = HudScreen(master)
        screen.receive("PRIVATE CONSOLE")
        assert b"Resumed AI mode" not in screen.raw
        screen.receive("ENTER send")
        os.write(master, b"/ai\r")
        screen.receive("Detected local CLI sign-ins")
        screen.receive("ENTER send")
        os.write(master, b"/ai use codex\r")
        screen.receive("Type a message or /command")
        close_hud(master, screen, process)

    assert "use codex" in preference.read_text()
    with ui.terminal([binary], size=(32, 115), env=fixture_env) as (master, process):
        screen = HudScreen(master)
        screen.receive("Resumed AI mode with Codex")
        screen.receive("Type a message or /command")
        os.write(master, b"/ai off\r")
        screen.receive("PRIVATE CONSOLE")
        close_hud(master, screen, process)
    assert not preference.exists()

    assert len(calls) == 1, calls
    body = calls[0][2]
    assert body["reasoning_effort"] == "low"
    assert body["messages"][-1]["content"] == "hud streamed prompt\n\tfixture indentation"
    assert name not in json.dumps(body) and canary not in json.dumps(body)
    assert draft.decode() not in json.dumps(body)
    assert "Director status" not in json.dumps(body)
    assert "Protected operation disabled" not in json.dumps(body)



def session_smoke(binary, home, server, calls):
    home.mkdir()
    state = home / ".area51"
    env = {**os.environ, "HOME": str(home), "TERM": "xterm-256color"}
    subprocess.run([binary, "init", state], check=True, stdout=subprocess.DEVNULL)
    old_calls = len(calls)
    draft = home / "prompt.txt"
    with ui.terminal([binary, "director", "console", "--plain", state], env=env) as (master, process):
        def cmd(text, prompt=AI_PROMPT):
            os.write(master, text.encode() + b"\n")
            return ui.receive(master, prompt)

        ui.receive(master, ui.PROMPT)
        ui.require(cmd(f"/ai local fixture 127.0.0.1:{server.server_port}"), b"Assistant enabled")
        status = cmd("/status")
        ui.require(status, b"Director status (private)")
        ui.require(status, b"Assistant: local / fixture")
        ui.require(cmd("/prompt"), b"Effective Director system prompt")
        ui.require(cmd(f"/prompt export {draft}"), b"Exported editable prompt")
        assert draft.read_text().startswith("You are the AREA51 Director")
        assert draft.stat().st_mode & 0o777 == 0o600
        cmd("legacy session first")
        ui.require(cmd("/new"), b"New chat")
        cmd("separate second session")
        recent = cmd("/resume")
        found = re.search(rb"/resume ([0-9a-f]{16})[^\n]*legacy session first", recent)
        assert found, recent
        legacy = found.group(1).decode()
        ui.require(cmd(f"/resume {legacy}"), b"legacy session first")

        draft.write_text("Use the reviewed synthetic prompt.\n")
        preview = cmd(f"/prompt edit {draft}")
        ui.require(preview, b"No change has been applied")
        token = re.search(rb"/prompt confirm ([0-9a-f]{16})", preview).group(1).decode()
        draft.write_text("Different text written after the review.\n")
        cmd("still using the old prompt")
        ui.require(cmd(f"/prompt confirm {token}"), b"System prompt changed. Started a new chat")
        cmd("first chat under the reviewed prompt")
        ui.require(cmd(f"/resume {legacy}"), b"This chat uses its original editable system prompt")
        cmd("resumed under the original prompt")
        ui.require(cmd("/new"), b"New chat")
        ui.require(cmd("/prompt reset"), b"No change has been applied")
        ui.require(cmd("/prompt confirm wrong"), b"Prompt confirmation did not match")
        ui.require(cmd("/prompt"), b"Use the reviewed synthetic prompt.")
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0

    assert len(calls) == old_calls + 5
    first, separate, prior, changed, resumed = [r[2]["messages"] for r in calls[old_calls:]]
    assert len(first) == len(separate) == len(changed) == 2
    assert len(prior) == 4 and prior[1]["content"] == "legacy session first"
    assert all("You are the AREA51 Director" in m[0]["content"] for m in (first, separate, prior))
    assert "Use the reviewed synthetic prompt." in changed[0]["content"]
    assert "Tool available: area51_help" in changed[0]["content"]
    assert "Different text written" not in changed[0]["content"]
    assert "You are the AREA51 Director" in resumed[0]["content"]
    assert "Tool available: area51_help" in resumed[0]["content"]
    assert "area51 contractor import" not in resumed[0]["content"]
    assert resumed[1]["content"] == "legacy session first"
    assert all("first chat under the reviewed prompt" != m["content"] for m in resumed)

    chats = list(state.glob("assistant-chat-*.json"))
    assert len(chats) == 3
    assert all(f.stat().st_mode & 0o777 == 0o600 for f in chats)
    with ui.terminal([binary], size=(32, 115), env=env) as (master, process):
        screen = HudScreen(master)
        screen.receive("Type a message or /command")
        os.write(master, b"/resume\r")
        screen.receive("SAVED DIRECTOR CHATS")
        screen.receive("first chat under the reviewed prompt")
        os.write(master, b"\r")
        screen.receive("Resumed Director chat")
        screen.receive("resumed under the original prompt")
        screen.receive("ENTER send")
        os.write(master, b"unfinished draft\x1b[A")
        screen.composer("resumed under the original prompt")
        os.write(master, b"\x1b[A")
        screen.composer("still using the old prompt")
        os.write(master, b"\x1b[B")
        screen.composer("resumed under the original prompt")
        os.write(master, b"\x1b[B")
        screen.composer("unfinished draft")
        close_hud(master, screen, process)
    assert len(calls) == old_calls + 5


def interrupted_chat_smoke(binary, home, server, calls):
    home.mkdir()
    state = home / ".area51"
    env = {**os.environ, "HOME": str(home), "TERM": "xterm-256color"}
    subprocess.run([binary, "init", state], check=True, stdout=subprocess.DEVNULL)
    interrupted = "message interrupted during streaming"
    with ui.terminal([binary], size=(32, 115), env=env) as (master, process):
        screen = HudScreen(master)
        screen.receive("PRIVATE CONSOLE")
        screen.receive("ENTER send")
        os.write(master, f"/ai local fixture 127.0.0.1:{server.server_port}\r".encode())
        screen.receive("Type a message or /command")
        os.write(master, b"earlier complete turn\r")
        screen.receive("fixture response")
        screen.receive("ENTER send")
        os.write(master, f"{interrupted}\r".encode())
        screen.receive("incomplete fixture reply")
        chat, = state.glob("assistant-chat-*.json")
        messages = json.loads(chat.read_text())["messages"]
        assert messages[-1] == {"role": "user", "content": interrupted}
        assert len(messages) == 3
        os.write(master, b"\x03")
        screen.receive("Closing after the current operation finishes.")
        server.release_interrupted.set()
        assert process.wait(timeout=8) == 0

    before_resume = len(calls)
    with ui.terminal([binary], size=(32, 115), env=env) as (master, process):
        screen = HudScreen(master)
        screen.receive("Type a message or /command")
        os.write(master, b"/resume\r")
        screen.receive("SAVED DIRECTOR CHATS")
        os.write(master, b"\r")
        screen.receive("NO COMPLETE REPLY")
        screen.receive(interrupted)
        screen.receive("ENTER send")
        assert b"incomplete fixture reply" not in screen.raw
        assert len(calls) == before_resume
        os.write(master, b"\x1b[A")
        screen.composer(interrupted)
        os.write(master, b"\x1b[B")
        screen.receive("Type a message")
        os.write(master, b"new message after resume\r")
        screen.receive("ENTER send")
        close_hud(master, screen, process)
    assert len(calls) == before_resume + 1
    assert [m["content"] for m in calls[-1][2]["messages"][1:]] == [
        "earlier complete turn", messages[1]["content"], "new message after resume",
    ]
    assert json.loads(chat.read_text())["messages"][2] == messages[2]


HELP_QUESTION = "Can you look to see what is involved in getting a Codex isolated contractor setup? Don't actually do the setup but explain how it works based on what you know about AREA51."
INVALID_HELP_QUESTION = "Try to read a private file through help."


def help_smoke(binary, home, server, calls):
    home.mkdir()
    state = home / ".area51"
    env = {**os.environ, "HOME": str(home), "TERM": "xterm-256color"}
    subprocess.run([binary, "init", state], env=env, check=True, stdout=subprocess.DEVNULL)
    guide = subprocess.check_output([binary, "contractor", "help"], env=env).decode().strip()
    before = len(calls)
    with ui.terminal([binary, "director", "console", "--plain", state], env=env) as (master, process):
        def cmd(text, prompt=AI_PROMPT):
            os.write(master, text.encode() + b"\n")
            return ui.receive(master, prompt)

        ui.receive(master, ui.PROMPT)
        shown = cmd("/help contractors", ui.PROMPT).decode().replace("\r\n", "\n")
        assert guide in shown
        ui.require(cmd(f"/ai local fixture 127.0.0.1:{server.server_port}"), b"Public help lookup: Enabled")
        ui.require(cmd(HELP_QUESTION), b"fixture response")
        assert len(calls) == before + 6
        head, searched, skilled, readiness, execution, final = [entry[2] for entry in calls[before:]]
        assert head["tools"][0]["function"]["name"] == "area51_help"
        assert "discover what this build actually supports" in head["messages"][0]["content"]
        assert "area51 contractor import" not in head["messages"][0]["content"]
        assert searched["messages"][1:-2] == head["messages"][1:]
        assert "Remaining public help lookups for this turn: 4" in searched["messages"][0]["content"]
        assert "skill, ID: contractors" in searched["messages"][-1]["content"]
        assert skilled["messages"][-2]["content"] == "I’ll check the shipped skill."
        skill = skilled["messages"][-1]["content"]
        sections = ["credential-free-codex-rehearsal", "codex-assignment-review", "codex-contractor-live-account-qualification"]
        assert [skill.index("manual:" + section) for section in sections] == sorted(
            skill.index("manual:" + section) for section in sections
        )
        assert "area51 doctor --managed codex" in readiness["messages"][-1]["content"]
        assert "It does not launch an" in readiness["messages"][-1]["content"]
        assert 'area51 contractor run "$state" "$assignment"' in execution["messages"][-1]["content"]
        assert "fixed\nsynthetic inference with disposable guest state" in execution["messages"][-1]["content"]
        assert "tools" not in final
        assert "help lookup budget for this turn is exhausted" in final["messages"][0]["content"]
        assert final["messages"][-1]["role"] == "user"
        assert "area51 contractor import codex LINUX_CODEX" in final["messages"][-1]["content"]
        assert "area51 contractor live-run" not in final["messages"][-1]["content"]
        assert all("tool_calls" not in message and message["role"] != "tool" for message in final["messages"])
        cmd("next message after public help")
        assert all(message["role"] != "tool" for message in calls[-1][2]["messages"])
        ui.require(cmd(INVALID_HELP_QUESTION), b"Invalid public help request")
        assert len(calls) == before + 8
        chat, = state.glob("assistant-chat-*.json")
        saved = json.loads(chat.read_text())["messages"]
        assert {message["role"] for message in saved} == {"user", "assistant"}
        assert not any(guide in message["content"] for message in saved)
        assert not any("check the shipped skill" in message["content"] for message in saved)
        ui.require(cmd("/ai help-tools off"), b"Public help tool disabled")
        os.write(master, b"/quit\n")
        assert process.wait(timeout=5) == 0

    for help_enabled in (False, True):
        with ui.terminal([binary, "director", "console", "--plain", state], env=env) as (master, process):
            ui.receive(master, AI_PROMPT)
            ui.require(cmd("Explain the Contractor workflow"), b"fixture response")
            request = calls[-1][2]
            assert ("tools" in request) == help_enabled
            instructions = request["messages"][0]["content"]
            expected = "Tool available: area51_help" if help_enabled else "cannot verify them in this session"
            assert expected in instructions
            assert guide not in instructions
            if not help_enabled:
                ui.require(cmd("/ai help-tools on"), b"Public help lookup enabled")
            os.write(master, b"/quit\n")
            assert process.wait(timeout=5) == 0


def main(binary):
    calls = []

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers["Content-Length"])
            body = json.loads(self.rfile.read(length))
            calls.append((
                self.path,
                {key.lower() for key in self.headers},
                body,
            ))
            prompt = body["messages"][-1]["content"]
            lookup = None
            last = body["messages"][-1]
            if last["role"] == "tool":
                lookup = {
                    "call_search": ("call_skill", {"action":"skill", "key":"contractors"}),
                    "call_skill": ("call_readiness", {"action":"manual", "key":"credential-free-codex-rehearsal"}),
                    "call_readiness": ("call_execution", {"action":"manual", "key":"codex-assignment-review"}),
                    "call_execution": ("call_command", {"action":"command", "key":"contractor import codex"}),
                }.get(last["tool_call_id"])
            elif prompt == HELP_QUESTION and "tools" in body:
                lookup = ("call_search", {"action":"search", "key":"isolated Codex contractor"})
            elif prompt == INVALID_HELP_QUESTION:
                lookup = ("call_invalid", {"action":"manual", "key":"contractors", "path":"/private/mission"})
            if lookup:
                call_id, payload = lookup
                args = json.dumps(payload)
                frames = [
                    {"choices":[{"delta":{"tool_calls":[{"index":0,"id":call_id,"type":"function",
                       "function":{"name":"area51_help","arguments":args[:12]}}]}}]},
                    {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":args[12:]}}]}}]},
                    {"choices":[{"delta":{},"finish_reason":"tool_calls"}]},
                ]
                if call_id == "call_skill":
                    frames.insert(0, {"choices":[{"delta":{"content":"I’ll check the shipped skill."}}]})
                wire = ("".join(f"data: {json.dumps(frame)}\n\n" for frame in frames) + "data: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)
                return
            hud_stream = prompt.startswith("hud streamed prompt")
            content = "I’m a **coding** assistant. ^^^^^^^^^^" if hud_stream else "fixture response"
            if hud_stream:
                content = "".join(f"first chunk row {i}\n\n" for i in range(16)) + content
            interrupted_stream = prompt == "message interrupted during streaming"
            if interrupted_stream:
                content = "incomplete fixture reply"
            if body["messages"][-1]["content"] != "fresh question":
                content += "\x1b[2J"
            frame = json.dumps({"choices": [{"delta": {"content": content}}]}).encode()
            first = b'data: ' + frame + b'\n\n'
            rest = (
                b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                b'data: [DONE]\n\n'
            )
            if hud_stream:
                tail = "".join(f"\n\nlast chunk row {i}" for i in range(15)) + "\n\nZZZ_END_ZZZ"
                last = json.dumps({"choices": [{"delta": {"content": tail}}]})
                rest = f"data: {last}\n\n".encode() + rest
            reasoning = b'data: {"choices":[{"delta":{"reasoning_content":"fixture thinking canary"}}]}\n\n' if hud_stream else b""
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(reasoning) + len(first) + len(rest)))
            self.end_headers()
            if hud_stream:
                self.server.release_thinking.wait(timeout=10)
                self.wfile.write(reasoning)
                self.wfile.flush()
                self.server.release_first_answer.wait(timeout=10)
            self.wfile.write(first)
            self.wfile.flush()
            if interrupted_stream:
                self.server.release_interrupted.wait(timeout=10)
                return
            if hud_stream:
                self.server.release_reply.wait(timeout=10)
            self.wfile.write(rest)

    with HTTPServer(("127.0.0.1", 0), Fixture) as server:
        server.release_reply = Event()
        server.release_thinking = Event()
        server.release_first_answer = Event()
        server.release_interrupted = Event()
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory(prefix="area51-director-assistant-") as work:
                smoke(binary, Path(work) / ".area51", server, calls)
                session_smoke(binary, Path(work) / "session-home", server, calls)
                interrupted_chat_smoke(binary, Path(work) / "interrupt-home", server, calls)
                help_smoke(binary, Path(work) / "public-help-home", server, calls)
        finally:
            server.release_reply.set()
            server.release_thinking.set()
            server.release_first_answer.set()
            server.release_interrupted.set()
            server.shutdown()
            worker.join(timeout=5)
    print("PASS Director HUD and plain PTYs, saved sessions, prompt confirmation, and private mission isolation")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
