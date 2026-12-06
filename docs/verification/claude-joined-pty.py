"""Drive the fixed offline control protocol without ever supplying a login code."""
import errno
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
from pathlib import Path

root = Path(__file__).resolve().parent
app, claude, loader = sys.argv[1:4]
base = [app, "poc", "claude-managed-login-terminal", claude, loader]
env = {"PATH": "/usr/bin:/bin"}
ready = b"Offline Claude manual prompt ready."
wrong = b"SYNTHETIC_WRONG_INPUT_DO_NOT_RECORD"
success = b"Offline Director terminal passed"
reap = b"killed and reaped in"
modes = ["accept", "wrong", "revoke", "timeout", "disconnect"]

def run(mode):
    readout, writeout = os.pipe()
    pid, master = pty.fork()
    if pid == 0:
        os.close(readout)
        os.dup2(writeout, 1)
        os.dup2(writeout, 2)
        os.close(writeout)
        # Keep supervised app alive after PTY hangup so it has time to report
        # explicit verified reap. A disconnected terminal still denies I/O.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        os.execve(app, base + (["--revoke"] if mode == "revoke" else []), env)
    os.close(writeout)
    original = termios.tcgetattr(master)[3]
    seen = False
    logs, screen = bytearray(), bytearray()
    fds = {readout: logs, master: screen}
    done = None
    started = time.monotonic()
    try:
        while fds and time.monotonic() - started < 12:
            for fd in select.select(list(fds), [], [], .2)[0]:
                try:
                    data = os.read(fd, 4096)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    del fds[fd]
                    continue
                fds[fd].extend(data)
                assert len(logs) + len(screen) < 65536, "unbounded output"
            if not seen and ready in screen:
                seen = True
                assert not termios.tcgetattr(master)[3] & termios.ECHO
                if mode == "accept":
                    os.write(master, b"AREA51_SYNTHETIC_TERMINAL_INPUT\n")
                elif mode == "wrong":
                    os.write(master, wrong + b"\n")
                elif mode == "disconnect":
                    del fds[master]
                    os.close(master)
                    master = -1
        while time.monotonic() - started < 12:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                done = os.waitstatus_to_exitcode(status)
                break
            time.sleep(.01)
        if master >= 0 and seen:
            assert termios.tcgetattr(master)[3] == original, "foreground terminal settings not restored"
    finally:
        if master >= 0:
            os.close(master)
        os.close(readout)
        if done is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        elapsed = time.monotonic() - started
        assert all(value not in logs + screen for value in [wrong, b"https://", b"code_challenge=", b"Paste code here if prompted"]), "terminal material crossed"
        (root / f"{mode}.log").write_bytes(logs + f"Elapsed {elapsed:.3f} s, exit {done}\n".encode())
    assert seen, f"{mode}: actual CLI-ready signal absent"
    assert done == (0 if mode == "accept" else 1), (mode, done)
    assert reap in logs, (mode, "no supervisor-confirmed reap")
    assert (success in logs) == (mode == "accept")
    if mode == "timeout":
        assert b"deadline elapsed" in logs
    if mode == "revoke":
        assert b"execution authority is inactive" in logs
    if mode == "wrong":
        assert b"challenge did not match" in logs
    if mode == "disconnect":
        assert b"foreground" in logs or b"actual terminal" in logs
    print(f"{mode} passed ({elapsed:.3f} s)")

for mode in modes:
    run(mode)
no_tty = subprocess.run(base, env=env, input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, timeout=12)
(root / "no-tty.log").write_bytes(no_tty.stdout)
assert no_tty.returncode == 1
assert b"needs a controlling Director terminal" in no_tty.stdout
assert not any(marker in no_tty.stdout for marker in (b"broker ready", b"state", ready))
print("no-tty passed")
