#!/usr/bin/env python3
"""AREA51's synthetic two-host qualification and evidence coordinator."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import time

REPO = Path(__file__).resolve().parent.parent
SSH_OPTIONS = ("-oBatchMode=yes", "-oConnectTimeout=8", "-oStrictHostKeyChecking=yes",
               "-oForwardAgent=no", "-oClearAllForwardings=yes")
PLATFORMS = {"linux": "linux-x86_64", "macos": "macos-arm64"}
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
SCOPE = "Synthetic Functional MVP qualification only. No production authority or independent operational approval."
MARKER = ("Synthetic protected Native rehearsal passed with three confirmed requests, "
          "the exact artifact and clean worker teardown. Protected qualification remains separate.")

# Only audited, public evidence from the exact authorized project is collectable.
WRAPPER = {"source-sha256", "transfer-sha256", "qualification.log", "final-phase", "exit-status"}
TOP = set("""host source-sha256 package-sha256 package-bytes package.release commands.log source-check.log
build.log rust-version.log prepare-tests.log tests.log linux-rss-fallback.log smoke.log verify-retained.log
protected-sign.log protected-install.log protected-crossed-release.log protected-downgrade.log
protected-qualification-input.log protected-input-denial.log protected-native.log protected-verify-retained.log
protected-cleanup.log final-phase exit-status""".split())
HANDOFF = set("""PACKAGE-MANIFEST handoff.json handoff.sig publisher.pub reviewer.pub conformance.json
conformance-assembly.json conformance-codex.json .area51-release .area51-release.sig""".split())
PROTECTED = set("""archive.release source-sha256 package-bytes package-sha256 release-sha256 inventory-sha256
verifier-sha256 scope signer/publisher.pub signer/release.sig""".split())
SUBFILES = {
    "retention": {"run.log"},
    "three-locks": {"controls.log", "ledger-summary.json", "win.result.log", "loss.result.log",
                    "reference-pins.sha256", "cli-sha256"},
    "repository-native": {"controls.log", "run.log", "ledger-summary.json", "sources.review",
                           "assignment.review", "replacement.review", "cli-sha256"},
}
TERMINAL = {"final-phase", "exit-status", "evidence.sha256"}
MAX_ARCHIVE = 2 * 1024 ** 3
MAX_FILE = 32 * 1024 ** 2
MAX_COLLECTION = 4 * 1024 ** 3
WORK_ORG = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
ASSIGNMENT = re.compile(r"[1-9][0-9]{0,8}\Z")
LIVE_ARTIFACT = "63da76ed55ec7a126ea123fd66eb7b5d774672d5366f82bc8d19af4e2af6dd99"
LIVE_FILES = {"exit-status", "final-phase", "result/approved-review-sha256",
              "result/evidence/evidence.sha256", "result/evidence/mac-claude-result.json"}

# Worker wrappers survive driver and SSH disconnects. Opaque paths appear in the
# command line and PID check to distinguish reuse from the actual supervisor.
WORKER = r"""
set -euo pipefail
umask 077
attempt=$1 runner=$2 source=$3 transfer=$4 input=$5 cache=$6 checkout=$7
# Atomic reservation guards the launch even if an acknowledgement is lost.
mkdir -m 700 "$attempt/claim" 2>/dev/null || exit 0
printf '%s\n' "$$" > "$attempt/pid"
phase=setup
finish() {
    rc=$?
    trap - EXIT
    printf '%s\n' "$phase" > "$attempt/supervisor.final-phase"
    printf '%s\n' "$rc" > "$attempt/supervisor.exit-status.tmp"
    mv "$attempt/supervisor.exit-status.tmp" "$attempt/supervisor.exit-status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -m 700 "$attempt/home"
cd "$checkout"
exec_args=(/bin/bash "$runner" run "$source" "$transfer" "$input" "$attempt/run" "$cache" --functional-mvp)
phase=qualification
"${exec_args[@]}"
phase=complete
"""

REMOTE = r"""
set -euo pipefail
umask 077
mode=$1 token=$2 number=$3
[[ $token =~ ^[0-9a-f]{24}$ && $number =~ ^[1-3]$ ]] || exit 2
[[ $(uname -s):$(uname -m) == Darwin:arm64 ]] || exit 2
cd "$HOME/code/area51"
repo=$(pwd -P)
[[ ! -L target ]] || exit 2
mkdir -p -m 700 target
[[ -d target && -O target ]] || exit 2
[[ ! -L target/functional-mvp ]] || exit 2
mkdir -p -m 700 target/functional-mvp
root="$repo/target/functional-mvp"
batch="$root/$token"
attempt="$batch/attempt-$number"
if [[ $mode == prepare ]]; then
    mkdir -p -m 700 "$batch"
    [[ -O $batch && ! -L $batch ]] || exit 2
    mkdir -p -m 700 "$attempt"
fi
if [[ ! -e $attempt ]]; then
    [[ $mode == query ]] || exit 2
    printf '%s\n' missing
    exit 0
fi
[[ -d $attempt && ! -L $attempt && -O $attempt && ! -L $batch ]] || exit 2
case "$mode" in
    prepare) if [[ -e $attempt/claim ]]; then printf "%s\n" reserved; fi ;;
    query)
        if [[ -f $attempt/supervisor.exit-status ]]; then
            printf 'terminal %s %s\n' "$(cat "$attempt/supervisor.exit-status")" "$(cat "$attempt/supervisor.final-phase")"
        elif [[ -f $attempt/pid ]]; then
            pid=$(cat "$attempt/pid")
            [[ $pid =~ ^[1-9][0-9]*$ ]] || exit 2
            process=$(ps -ww -p "$pid" -o command= || :)
            if [[ $process == *"worker.sh $attempt "* ]]; then
                printf 'running %s\n' "$pid"
            else
                printf '%s\n' interrupted
            fi
        elif [[ -d $attempt/claim ]]; then
            printf '%s\n' waiting
        else
            printf '%s\n' staged
        fi ;;
    launch)
        source=$4 transfer=$5 helper=$6 worker=$7 seed=$8
        for pin in "$source" "$transfer" "$helper" "$worker"; do [[ $pin =~ ^[0-9a-f]{64}$ ]] || exit 2; done
        [[ ! -e $attempt/claim ]] || exit 0
        hash() { shasum -a 256 < "$1" | cut -d ' ' -f 1; }
        [[ $(hash "$attempt/source.tar.gz") == "$transfer" &&
           $(hash "$attempt/qualify-pair.sh") == "$helper" &&
           $(hash "$attempt/worker.sh") == "$worker" ]] || exit 2
        cache="$attempt/cache"
        mkdir -p -m 700 "$cache" "$attempt/bootstrap-home"
        if [[ $seed != - ]]; then
            [[ $seed =~ ^target/[A-Za-z0-9_./-]+$ ]] || exit 2
            physical=$(cd -- "$repo/$seed" && pwd -P)
            [[ $physical == "$repo/$seed" && $physical == "$repo/target/"* ]] || exit 2
            mkdir -p -m 700 "$cache/area51-build"
            for part in area51-build/libkrun area51-build/compiler-downloads area51-build/macos-krun-sysroot-debs area51-build/area51-target contractor-cache; do
                if [[ -e $physical/$part && ! -e $cache/$part ]]; then
                    [[ -d $physical/$part && ! -L $physical/$part && -O $physical/$part ]] || exit 2
                    parent="$cache"
                    if [[ $part == */* ]]; then parent="$cache/${part%/*}"; fi
                    COPYFILE_DISABLE=1 cp -cRp "$physical/$part" "$parent/"
                fi
            done
        fi
        path=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin
        env_args=("HOME=$attempt/bootstrap-home" "PATH=$path")
        tools="$repo/target/macos-tools"
        if [[ -x $tools/cargo/bin/rustup && -d $tools/rustup ]]; then
            env_args=("HOME=$attempt/bootstrap-home" "PATH=$tools/cargo/bin:$path" "CARGO_HOME=$tools/cargo" "RUSTUP_HOME=$tools/rustup")
        fi
        nohup /usr/bin/env -i "${env_args[@]}" /bin/bash "$attempt/worker.sh" "$attempt" "$attempt/qualify-pair.sh" "$source" "$transfer" "$attempt/source.tar.gz" "$cache" "$repo" \
            </dev/null >> "$attempt/supervisor.log" 2>&1 &
        printf 'started %s\n' "$!" ;;
    live-query)
        live="$attempt/live"
        [[ ! -L $live ]] || exit 2
        if [[ -f $live/exit-status && ! -L $live/exit-status ]]; then
            printf 'terminal %s %s\n' "$(cat "$live/exit-status")" "$(cat "$live/final-phase")"
        elif [[ -f $live/pid && ! -L $live/pid ]]; then
            pid=$(cat "$live/pid")
            [[ $pid =~ ^[1-9][0-9]*$ ]] || exit 2
            process=$(ps -ww -p "$pid" -o command= || :)
            if [[ $process == *"$live/launch.sh $attempt "* ]]; then
                printf 'running %s\n' "$pid"
            else
                printf '%s\n' interrupted
            fi
        elif [[ -e $live/claim ]]; then
            printf '%s\n' waiting
        else
            printf '%s\n' staged
        fi ;;
    live-launch)
        live="$attempt/live"
        [[ ! -L $live && $(cat "$attempt/supervisor.exit-status") == 0 &&
           $(cat "$attempt/run/exit-status") == 0 ]] || exit 2
        mkdir -p -m 700 "$live"
        [[ ! -e $live/claim ]] || exit 0
        if [[ ! -e $live/launch.sh ]]; then
            cat > "$live/launch.sh" <<'LIVE'
set -euo pipefail
umask 077
attempt=$1 repo=$2 home=$3 org=$4 assignment=$5 source=$6 archive_pin=$7
helper_pin=$8 verifier_pin=$9 publisher_pin=${10} reviewer_pin=${11}
live="$attempt/live"
mkdir -m 700 "$live/claim" 2>/dev/null || exit 0
printf '%s\n' "$$" > "$live/pid"
phase=verify
finish() {
    rc=$?
    trap - EXIT
    printf '%s\n' "$phase" > "$live/final-phase"
    printf '%s\n' "$rc" > "$live/exit-status.tmp"
    mv "$live/exit-status.tmp" "$live/exit-status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
[[ $org =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && $assignment =~ ^[1-9][0-9]{0,8}$ ]] || exit 2
for pin in "$source" "$archive_pin" "$helper_pin" "$verifier_pin" "$publisher_pin" "$reviewer_pin"; do
    [[ $pin =~ ^[0-9a-f]{64}$ ]] || exit 2
done
evidence="$attempt/run/evidence"
tree="$attempt/run/source"
helper="$tree/ops/run-functional-mac-claude.sh"
verifier="$attempt/cache/area51-bundle/area51"
archive="$evidence/area51-synthetic-macos-arm64.tar.gz"
handoff="$evidence/handoff"
publisher="$handoff/publisher.pub"
reviewer="$handoff/reviewer.pub"
hash() { [[ -f $1 && ! -L $1 ]] && shasum -a 256 < "$1" | cut -d ' ' -f 1; }
[[ $(hash "$helper") == "$helper_pin" && $(hash "$verifier") == "$verifier_pin" &&
   $(hash "$publisher") == "$publisher_pin" && $(hash "$reviewer") == "$reviewer_pin" ]]
[[ $(/usr/bin/env -i PATH=/usr/bin:/bin /bin/bash "$tree/ops/package-synthetic.sh" source-id) == "$source" ]]
phase=approved-work-claude
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin /bin/bash "$helper" \
    "$repo" "$verifier" "$home/.area51-retained-claude-work" "$org" "$assignment" "$source" \
    "$archive_pin" "$archive" "$handoff" "$publisher" "$reviewer" "$live/result" --execute-approved-work-claude
phase=complete
LIVE
        fi
        nohup /bin/bash "$live/launch.sh" "$attempt" "$repo" "$HOME" "${@:4}" \
            </dev/null >> "$live/supervisor.log" 2>&1 &
        printf 'started %s\n' "$!" ;;
    collect|live-collect)
        # Remainder of stdin is not interpreted as data; filenames are passed
        # through validated, shell-quoted arguments by the Linux coordinator.
        shift 3
        cd "$attempt"
        if [[ $mode == live-collect ]]; then
            [[ -d live && ! -L live ]] || exit 2
            cd live
            [[ -f exit-status && ! -L exit-status ]] || exit 2
        else
            [[ -f supervisor.exit-status && ! -L supervisor.exit-status ]] || exit 2
        fi
        paths=()
        for path in "$@"; do
            [[ $path =~ ^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$ && $path != *../* ]] || exit 2
            if [[ -e $path || -L $path ]]; then
                prefix=$path
                while [[ $prefix == */* ]]; do
                    prefix=${prefix%/*}
                    [[ -d $prefix && ! -L $prefix ]] || exit 2
                done
                [[ -f $path && ! -L $path ]] || exit 2
                paths+=("$path")
            fi
        done
        (( ${#paths[@]} > 0 )) || exit 2
        COPYFILE_DISABLE=1 tar -cf - "${paths[@]}" ;;
    *) exit 2 ;;
esac
"""


class Failure(Exception):
    pass


class Transport(Failure):
    pass


def need(condition, message):
    if not condition:
        raise Failure(message)


def sha(path):
    need(path.is_file() and not path.is_symlink(), f"not a regular file: {path}")
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def line(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size < 256,
         f"missing or invalid receipt: {path}")
    return path.read_text(encoding="utf-8").strip()


def write_json(path, value):
    temp = path.with_suffix(".tmp")
    with temp.open("w", encoding="utf-8") as file:
        json.dump(value, file, indent=2, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    os.replace(temp, path)


def allowed(platform):
    archive = f"area51-synthetic-{platform}.tar.gz"
    protected = f"area51-protected-{platform}.tar.gz"
    evidence = TOP | {archive, archive + ".release"}
    evidence |= {"handoff/" + name for name in HANDOFF}
    evidence |= {"protected/" + name for name in PROTECTED | {protected}}
    for step, names in SUBFILES.items():
        evidence |= {f"functional/{step}/{name}" for name in names | TERMINAL}
    return ({"supervisor.log", "supervisor.final-phase", "supervisor.exit-status", "pid"}
            | {"run/" + name for name in WRAPPER}
            | {"run/evidence/" + name for name in evidence})


def extract_public(stream, destination, whitelist):
    seen, total = set(), 0
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            name = member.name
            need(name in whitelist and name not in seen and member.isfile()
                 and not member.issparse(), f"unexpected collected member: {name!r}")
            limit = MAX_ARCHIVE if name.endswith(".tar.gz") else MAX_FILE
            total += member.size
            need(0 <= member.size <= limit and total <= MAX_COLLECTION, "collection size exceeds bound")
            seen.add(name)
            output = destination / name
            output.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as original, output.open("xb") as file:
                shutil.copyfileobj(original, file, length=1024 * 1024)


def terminal(path):
    return line(path / "exit-status") == "0" and line(path / "final-phase") == "complete"


def verify_step(path, filenames):
    need(terminal(path), f"functional supplement failed: {path}")
    seen = set()
    manifest = path / "evidence.sha256"
    need(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 65536,
         f"invalid functional manifest: {manifest}")
    for row in manifest.read_text(encoding="utf-8").splitlines():
        parts = row.split("  ", 1)
        need(len(parts) == 2 and DIGEST.fullmatch(parts[0]), "invalid evidence digest")
        expected, name = parts
        name = name.removeprefix("./")
        need(name in filenames | (TERMINAL - {"evidence.sha256"}) and name not in seen,
             f"unexpected or duplicate evidence file: {name}")
        seen.add(name)
        need(sha(path / name) == expected, f"evidence file changed: {name}")
    need(filenames | (TERMINAL - {"evidence.sha256"}) == seen, f"incomplete functional manifest: {path}")


def clean_env(home):
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C"}


def checked(command, log, cwd=None, env=None):
    with log.open("wb") as target:
        completed = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                   stdout=target, stderr=subprocess.STDOUT, check=False)
    need(completed.returncode == 0, f"exit {completed.returncode}: see {log}")


class Batch:
    def __init__(self, root, config):
        self.root, self.config = root, config
        self.source = config["source_sha256"]
        self.freeze = root / "freeze"
        self.runner = self.freeze / "source/ops/qualify-pair.sh"
        self.archive = self.freeze / "source.tar.gz"
        self.state = {"schema_version": 1, "scope": SCOPE, "source_sha256": self.source,
                      "transfer_sha256": None, "phase": "freeze", "status": "RUNNING",
                       "criteria": {f"FM-{i:02}": {"status": "BLOCKED", "reason": "Not verified.", "evidence": []}
                                   for i in range(1, 7)},
                      "hosts": {host: {"attempts": []} for host in PLATFORMS}}
        self.save()

    def save(self):
        write_json(self.root / "result.json", self.state)

    def stage(self):
        if not self.freeze.exists():
            checked(("/bin/bash", REPO / "ops/qualify-pair.sh", "freeze", self.source, self.freeze),
                    self.root / "freeze.log")
        need(terminal(self.freeze) and line(self.freeze / "source-sha256") == self.source
             and sha(self.freeze / "source-inventory") == self.source, "invalid frozen source")
        self.transfer = line(self.freeze / "transfer-sha256")
        need(DIGEST.fullmatch(self.transfer) and sha(self.archive) == self.transfer, "invalid source transfer")
        inventory = (self.freeze / "source-inventory").read_text(encoding="utf-8").splitlines()
        self.runner_pin = sha(self.runner)
        need(f"{self.runner_pin}  ops/qualify-pair.sh" in inventory, "frozen runner is not pinned")
        self.inventory = set(inventory)
        self.frozen("ops/functional-mvp.py")
        self.worker = self.root / "worker.sh"
        if not self.worker.exists():
            self.worker.write_text(WORKER, encoding="utf-8")
        need(self.worker.read_text(encoding="utf-8") == WORKER, "local worker launch recipe changed")
        self.state["transfer_sha256"] = self.transfer
        self.state["phase"] = "hosts"
        self.save()

    def remote_args(self, mode, number, *args):
        argv = ("/bin/bash", "-s", "--", mode, self.config["token"], str(number), *args)
        return ("ssh", "-T", *SSH_OPTIONS, "-p", str(self.config["mac_ssh_port"]),
                self.config["mac_ssh_host"], shlex.join(map(str, argv)))

    def remote(self, mode, number, *args):
        p = subprocess.run(self.remote_args(mode, number, *args), input=REMOTE.encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if p.returncode == 255:
            raise Transport(f"Mac SSH disconnected during {mode}; resume will observe the same attempt")
        need(p.returncode == 0, f"Mac {mode} exited {p.returncode}: {p.stderr.decode(errors='replace').strip()}")
        return p.stdout.decode("utf-8").strip()

    def attempt_dir(self, host, number):
        return self.root / "attempts" / host / str(number)

    def local_query(self, attempt):
        if not attempt.exists():
            return "missing"
        if (attempt / "supervisor.exit-status").exists():
            return f"terminal {line(attempt / 'supervisor.exit-status')} {line(attempt / 'supervisor.final-phase')}"
        if not (attempt / "pid").exists():
            return "waiting" if (attempt / "claim").exists() else "staged"
        pid = line(attempt / "pid")
        need(pid.isdigit() and int(pid) > 1, "invalid Linux supervisor PID")
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:
            return "interrupted"
        if os.fsencode(self.worker) in cmdline and os.fsencode(attempt) in cmdline:
            return f"running {pid}"
        return "interrupted"

    def local_launch(self, attempt):
        attempt.mkdir(parents=True, exist_ok=True)
        cache = attempt / "cache"
        cache.mkdir(exist_ok=True)
        seed = self.config.get("linux_cache")
        if seed:
            for entry in ("area51-build/libkrun", "area51-build/area51-target",
                          "area51-build/compiler-downloads", "contractor-cache"):
                source, target = Path(seed) / entry, cache / entry
                if source.exists() and not target.exists():
                    need(source.is_dir() and not source.is_symlink(), "unsafe Linux cache entry")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with (attempt / "cache.log").open("ab") as log:
                        p = subprocess.run(("cp", "-a", "--reflink=auto", source, target),
                                           stdout=log, stderr=log, check=False)
                    need(p.returncode == 0, "unable to prepare Linux build cache")
        home = attempt / "bootstrap-home"
        home.mkdir(exist_ok=True)
        env = clean_env(home)
        # Only the project-local Rust caches are candidates, never account homes.
        for tools in (REPO / "target/linux-tools", REPO / "target/area51-build/rustup-bootstrap"):
            if (tools / "cargo/bin/rustup").is_file() and (tools / "rustup").is_dir():
                env.update(PATH=f"{tools}/cargo/bin:{env['PATH']}",
                           CARGO_HOME=str(tools / "cargo"), RUSTUP_HOME=str(tools / "rustup"))
                break
        with (attempt / "supervisor.log").open("ab") as log:
            subprocess.Popen(("/bin/bash", self.worker, attempt, self.runner, self.source,
                              self.transfer, self.archive, cache, REPO), env=env,
                             stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                             start_new_session=True)

    def mac_launch(self, number):
        if self.remote("prepare", number) == "reserved":
            return
        path = f"code/area51/target/functional-mvp/{self.config['token']}/attempt-{number}"
        destination = f"{self.config['mac_ssh_host']}:{path}/"
        for file in (self.archive, self.runner, self.worker):
            p = subprocess.run(("scp", "-q", *SSH_OPTIONS, "-P", str(self.config["mac_ssh_port"]),
                                file, destination), check=False)
            if p.returncode != 0:
                raise Transport("Mac staging transfer failed; resume will observe the same attempt")
        self.remote("launch", number, self.source, self.transfer, self.runner_pin,
                    sha(self.worker), self.config.get("mac_cache") or "-")

    def mac_collect(self, number, attempt):
        self.collect_remote("collect", number, attempt, allowed(PLATFORMS["macos"]))

    def collect_remote(self, mode, number, attempt, whitelist):
        if attempt.exists():
            return
        attempt.parent.mkdir(parents=True, exist_ok=True)
        incoming = attempt.with_name(f".incoming-{number}-{secrets.token_hex(5)}")
        incoming.mkdir()
        try:
            with (attempt.parent / f"{mode}-{number}.log").open("ab") as log:
                process = subprocess.Popen(self.remote_args(mode, number, *sorted(whitelist)),
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
                try:
                    process.stdin.write(REMOTE.encode())
                    process.stdin.close()
                    try:
                        extract_public(process.stdout, incoming, whitelist)
                    except (OSError, tarfile.TarError) as exc:
                        process.stdout.close()
                        if process.wait() == 255:
                            raise Transport("Mac collection disconnected; resume will re-collect") from exc
                        raise
                    process.stdout.close()
                    code = process.wait()
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                if code == 255:
                    raise Transport("Mac collection disconnected; resume will collect the same attempt")
                need(code == 0, f"Mac collection failed (exit {code})")
            status_file = "exit-status" if mode == "live-collect" else "supervisor.exit-status"
            need((incoming / status_file).is_file(), "incomplete Mac collection")
            incoming.rename(attempt)
        finally:
            if incoming.exists():
                shutil.rmtree(incoming)

    def observe_host(self, host, started):
        report = self.state["hosts"][host]
        report["attempts"] = []
        for number in range(1, self.config["max_attempts"] + 1):
            attempt = self.attempt_dir(host, number)
            remote = host == "macos"
            if remote and attempt.exists():
                state = f"terminal {line(attempt / 'supervisor.exit-status')} {line(attempt / 'supervisor.final-phase')}"
            else:
                state = self.remote("query", number) if remote else self.local_query(attempt)
            entry = {"number": number, "state": state, "evidence": str(attempt)}
            report["attempts"].append(entry)
            if state.startswith("terminal "):
                match = re.fullmatch(r"terminal ([0-9]+) ([a-z-]+)", state)
                need(match is not None, "invalid host terminal receipt")
                entry.update(exit_code=int(match[1]), phase=match[2])
                if remote:
                    self.mac_collect(number, attempt)
                    need(line(attempt / "supervisor.exit-status") == match[1]
                         and line(attempt / "supervisor.final-phase") == match[2],
                         "Mac terminal receipt changed during transfer")
                if entry["exit_code"] == 0:
                    need(entry["phase"] == "complete" and terminal(attempt / "run")
                         and terminal(attempt / "run/evidence"), "zero exit without terminal host proof")
                    report["selected_path"] = str(attempt / "run")
                    return Path(report["selected_path"])
                continue
            if state in {"missing", "staged"} and (host, number) not in started:
                if remote:
                    self.mac_launch(number)
                else:
                    self.local_launch(attempt)
                started.add((host, number))
                entry["state"] = "launched"
            elif state == "interrupted":
                raise Failure(f"{host} supervisor disappeared without terminal proof; no duplicate launch")
            else:
                need(state in {"waiting", "staged", "missing"} or re.fullmatch(r"running [1-9][0-9]*", state),
                     f"invalid host status: {state!r}")
            return None
        raise Failure(f"{host} exhausted {self.config['max_attempts']} recorded attempts")

    def hosts(self):
        started = set()
        selected, failed = {}, {}
        deadline = time.monotonic() + 5400
        while len(selected) + len(failed) != 2:
            if time.monotonic() >= deadline:
                raise Transport("qualification observation window expired; resume will observe existing hosts")
            for host in PLATFORMS:
                if host not in selected and host not in failed:
                    try:
                        path = self.observe_host(host, started)
                        if path:
                            selected[host] = path
                    except Transport:
                        raise
                    except Failure as exc:
                        failed[host] = str(exc)
                        self.state["hosts"][host]["error"] = str(exc)
                    self.save()
            if len(selected) + len(failed) != 2:
                time.sleep(5)
        need(not failed, " | ".join(failed.values()))
        return selected

    def retained_hosts(self, previous):
        self.state["hosts"] = previous["hosts"]
        selected = {}
        for host in PLATFORMS:
            report = self.state["hosts"][host]
            path = Path(report["selected_path"])
            matches = [self.attempt_dir(host, n) / "run"
                       for n in range(1, self.config["max_attempts"] + 1)]
            need(path in matches and terminal(path) and terminal(path / "evidence"),
                 "live attachment requires retained terminal host evidence")
            selected[host] = path
        return selected

    def frozen(self, path):
        file = self.freeze / "source" / path
        need(f"{sha(file)}  {path}" in self.inventory, f"frozen tool drift: {path}")
        return file

    def archives(self, hosts):
        inputs = {}
        for host, run in hosts.items():
            evidence = run / "evidence"
            platform = PLATFORMS[host]
            need(line(run / "source-sha256") == line(evidence / "source-sha256") == self.source
                 and line(run / "transfer-sha256") == self.transfer, "selected host source or transfer differs")
            ordinary = evidence / f"area51-synthetic-{platform}.tar.gz"
            protected = evidence / "protected" / f"area51-protected-{platform}.tar.gz"
            ordinary_pin, protected_pin = sha(ordinary), sha(protected)
            need(ordinary_pin == line(evidence / "package-sha256") and
                 protected_pin == line(evidence / "protected/package-sha256"), "archive digest differs")
            need(MARKER in (evidence / "protected-native.log").read_text(encoding="utf-8").splitlines(),
                 "protected Native rehearsal marker is missing")
            inputs[host] = ordinary
            self.state["hosts"][host].update(
                ordinary_archive=str(ordinary), ordinary_sha256=ordinary_pin,
                protected_archive=str(protected), protected_sha256=protected_pin,
                protected_receipt_sha256=line(evidence / "protected/release-sha256"))
        return inputs

    def unchanged_copy(self, source, destination, expected=None):
        actual = sha(source)
        need(expected is None or actual == expected, f"copy input digest differs: {source}")
        if not destination.exists():
            temporary = destination.with_name(destination.name + ".tmp")
            shutil.copy2(source, temporary)
            need(sha(temporary) == actual, f"copy changed: {source}")
            temporary.replace(destination)
        need(sha(destination) == actual, f"retained artifact changed: {destination}")

    def cryptographic_pair(self, hosts):
        pins = self.root / "public-pins"
        pins.mkdir(exist_ok=True)
        for host, run in hosts.items():
            evidence = run / "evidence"
            paths = {"publisher.pub": "handoff/publisher.pub", "reviewer.pub": "handoff/reviewer.pub",
                     "protected-publisher.pub": "protected/signer/publisher.pub",
                     "protected-release-sha256": "protected/release-sha256"}
            for name, rel in paths.items():
                self.unchanged_copy(evidence / rel, pins / f"{host}-{name}")
        provenance = pins / "scope"
        provenance.write_text("Captured synthetic runner pins; not independently supplied operational keys.\n",
                              encoding="utf-8")
        linux = hosts["linux"]
        expected = line(linux / "evidence/protected/verifier-sha256")
        need(DIGEST.fullmatch(expected), "bad Linux verifier pin")
        verifier_dir = self.root / "verifier"
        verifier_dir.mkdir(exist_ok=True)
        verifier = verifier_dir / "area51"
        self.unchanged_copy(linux.parent / "cache/area51-bundle/area51", verifier, expected)
        home = self.root / "verification-home"
        home.mkdir(exist_ok=True)
        repeats = self.root / "verification-attempts"
        repeats.mkdir(exist_ok=True)
        attempt = repeats / secrets.token_hex(8)
        attempt.mkdir()
        pair = self.root / "pair"
        observed = attempt / "pair"
        checked(("/bin/bash", self.runner, "verify", self.source, verifier, hosts["linux"],
                 hosts["macos"], pins, observed), attempt / "verify.log", env=clean_env(home))
        need(terminal(observed) and line(observed / "source-sha256") == self.source
             and line(observed / "transfer-sha256") == self.transfer, "invalid paired verification")
        if not pair.exists():
            observed.rename(pair)
        else:
            need(terminal(pair) and line(pair / "source-sha256") == self.source
                 and line(pair / "transfer-sha256") == self.transfer, "prior paired verification changed")
        self.state["pair"] = str(pair)
        self.state["verification_receipt"] = str(attempt / "verify.log")
        return verifier

    def criterion(self, name, status, *evidence, reason=None):
        self.state["criteria"][name] = {"status": status, "evidence": [str(path) for path in evidence]}
        if reason:
            self.state["criteria"][name]["reason"] = reason
        self.save()

    def verify_functional(self, hosts):
        self.state["phase"] = "three-cell-workflow"
        for host, run in hosts.items():
            evidence = run / "evidence/functional"
            for key in ("three-locks", "repository-native"):
                folder = evidence / key
                verify_step(folder, SUBFILES[key])
                manifest = run / "evidence/handoff/PACKAGE-MANIFEST"
                row = re.findall(r"^file \./area51 \S+ ([a-f0-9]{64})$", manifest.read_text(), re.M)
                need(len(row) == 1 and line(folder / "cli-sha256") == row[0], "supplement CLI pin differs")
        cells = [hosts[h] / "evidence/functional/three-locks" for h in PLATFORMS]
        for name in ("win.result.log", "loss.result.log", "reference-pins.sha256"):
            need(sha(cells[0] / name) == sha(cells[1] / name), f"paired Three Locks {name} differs")
        self.criterion("FM-02", "PASS", *(path / "evidence/functional" for path in hosts.values()))
        self.state["phase"] = "enforcement"
        index = self.root / "mvp-evidence-index.json"
        checked((sys.executable, "-I", self.frozen("ops/review-mvp-evidence.py"), self.source,
                 hosts["linux"] / "evidence", hosts["macos"] / "evidence"), index)
        self.criterion("FM-03", "PASS", index)
        self.state["phase"] = "retention"
        retained = [host / "evidence/functional/retention" for host in hosts.values()]
        for folder in retained:
            verify_step(folder, SUBFILES["retention"])
        self.criterion("FM-04", "PASS", *(folder / "evidence.sha256" for folder in retained))

    def run_work_claude(self, live):
        run = Path(self.state["hosts"]["macos"]["selected_path"])
        number = int(run.parent.name)
        observed = live / "mac-observed"
        org, assignment = self.config["work_org"], self.config["work_assignment"]
        if not observed.exists():
            evidence, pins = run / "evidence", self.root / "public-pins"
            approved_helper = self.frozen("ops/run-functional-mac-claude.sh")
            deadline = time.monotonic() + 1800
            launched = False
            while time.monotonic() < deadline:
                status = self.remote("live-query", number)
                if status.startswith("terminal "):
                    match = re.fullmatch(r"terminal ([0-9]+) ([a-z-]+)", status)
                    need(match is not None, "invalid Mac work Claude terminal receipt")
                    self.collect_remote("live-collect", number, observed, LIVE_FILES)
                    need(line(observed / "exit-status") == match[1] and
                         line(observed / "final-phase") == match[2], "Mac work Claude receipt drift")
                    break
                if status == "staged" and not launched:
                    self.remote("live-launch", number, org, assignment, self.source,
                                self.state["hosts"]["macos"]["ordinary_sha256"], sha(approved_helper),
                                line(evidence / "protected/verifier-sha256"),
                                sha(pins / "macos-publisher.pub"), sha(pins / "macos-reviewer.pub"))
                    launched = True
                elif status == "interrupted":
                    raise Transport("Mac work Claude outcome unknown; no new provider call will be made")
                else:
                    need(status in {"waiting", "staged"} or re.fullmatch(r"running [1-9][0-9]*", status),
                         "invalid Mac work Claude status")
                time.sleep(5)
            else:
                raise Transport("Mac work Claude coordinator wait expired; resume observes the same attempt")
        need(terminal(observed), "approved Mac work Claude execution did not complete; no automatic retry")
        receipt = observed / "result/approved-review-sha256"
        review = line(receipt)
        need(DIGEST.fullmatch(review), "missing separately validated Mac assignment review digest")
        result = observed / "result/evidence/mac-claude-result.json"
        need(result.is_file() and not result.is_symlink() and result.stat().st_size <= 65536,
             "invalid typed Mac work Claude result")
        typed = json.loads(result.read_text(encoding="utf-8"))
        need(isinstance(typed, dict) and typed.get("assignment_id") == int(assignment),
             "Mac work Claude result differs from the approved Assignment")
        return observed / "result/evidence", review, LIVE_ARTIFACT

    def verify_live(self, verifier, archives, attachment=None, review=None, artifact=None):
        self.state["phase"] = "live-evidence"
        live = self.root / "live-evidence"
        live.mkdir(exist_ok=True)
        tool = self.frozen("ops/functional-live-evidence.py")
        prior = REPO / "target/fork-mvp-9a43ce12-linux-live-repeat"
        prior_evidence = REPO / "target/fork-mvp-9a43ce12-linux/evidence"
        prior_pins = REPO / "target/fork-mvp-9a43ce12-collected/synthetic-review-pins"
        clean = clean_env(self.root / "verification-home")
        historic = live / "historical-linux.json"
        if not all(path.is_dir() for path in (prior, prior_evidence, prior_pins)):
            self.criterion("FM-05", "BLOCKED", reason="Historical Linux Native and Codex evidence is unavailable.")
            return
        try:
            checked((sys.executable, "-I", tool, "verify-historical-linux", verifier,
                     prior, prior_evidence, prior_pins), historic, env=clean)
        except Failure:
            self.criterion("FM-05", "BLOCKED", historic,
                           reason="Historical Linux evidence could not be authenticated.")
            return
        self.state["historical_linux_scope"] = "Prior authorized release only, not a live run of this source."

        accepted = live / "accepted"
        if attachment is None and accepted.is_dir():
            config = json.loads((accepted / "approved-pins.json").read_text())
            attachment, review, artifact = accepted / "evidence", config["review"], config["artifact"]
        if attachment is None and self.config.get("work_org"):
            try:
                attachment, review, artifact = self.run_work_claude(live)
            except Transport:
                raise
            except (Failure, OSError, ValueError) as exc:
                self.criterion("FM-05", "FAIL", historic, live / "mac-observed", reason=str(exc))
                return
        if attachment is None:
            self.criterion("FM-05", "BLOCKED", historic,
                           reason="Attach exact completed Mac work Claude evidence and independently approved pins.")
            return
        need(DIGEST.fullmatch(review) and DIGEST.fullmatch(artifact), "invalid approved attachment pins")
        retain = live / f"attachment-{secrets.token_hex(8)}"
        retain.mkdir()
        stage = retain / "evidence"
        stage.mkdir()
        try:
            need(attachment.is_dir() and not attachment.is_symlink() and
                 {p.name for p in attachment.iterdir()} == {"mac-claude-result.json", "evidence.sha256"},
                 "unexpected live attachment shape")
            for name in ("mac-claude-result.json", "evidence.sha256"):
                file = attachment / name
                need(file.is_file() and not file.is_symlink() and file.stat().st_size <= 1024 ** 2,
                     "expected a bounded regular attachment file")
                self.unchanged_copy(file, stage / name)
            checked((sys.executable, "-I", tool, "verify-attachment", self.source, archives["macos"],
                     review, artifact, stage), retain / "validation.json", env=clean)
            write_json(retain / "approved-pins.json", {"review": review, "artifact": artifact})
            if not accepted.exists():
                retain.rename(accepted)
            else:
                need(sha(stage / "evidence.sha256") == sha(accepted / "evidence/evidence.sha256")
                     and sha(retain / "approved-pins.json") == sha(accepted / "approved-pins.json"),
                     "an accepted live attachment is immutable")
        except (Failure, OSError, ValueError) as exc:
            self.criterion("FM-05", "BLOCKED", historic, retain, reason=str(exc))
            return
        self.criterion("FM-05", "PASS", historic, accepted / "validation.json",
                       accepted / "approved-pins.json")

    def handoff(self, hosts):
        self.state["phase"] = "handoff"
        note = self.root / "HANDOFF.md"
        note.write_text(
            "# AREA51 Functional MVP evidence\n\n"
            f"{SCOPE}\n\n"
            f"Both qualified hosts used source `{self.source}` and transfer `{self.transfer}`. "
            "Use the ordinary install procedure in the repository's `INSTALLATION.md`; "
            "the Functional MVP procedure is in `docs/FUNCTIONAL_MVP_HANDOFF.md`.\n\n"
            "See `result.json` for overall PASS, FAIL or BLOCKED, exact archive digests, criterion IDs, "
            "per-attempt receipts and selected paths. Inspect `pair/` for signature verification and "
            "`public-pins/` for captured synthetic keys. Use the separately documented ordinary "
            "install command only on the same platform. Do not attempt protected activation or treat "
            "runner pins as independent operational approval. Synthetic qualification uses no accounts. "
            "Historical Linux receipts and the explicitly authorized work Claude result, if present, "
            "are retained separately.\n",
            encoding="utf-8")
        manifested = {note, self.root / "mvp-evidence-index.json", self.freeze / "source-inventory"}
        for folder in (self.root / "pair", self.root / "public-pins"):
            manifested |= {path for path in folder.iterdir() if path.is_file()}
        for host, run in hosts.items():
            for name in allowed(PLATFORMS[host]):
                path = run.parent / name
                if path.is_file():
                    manifested.add(path)
        for path in (self.root / "live-evidence").glob("historical-linux.json"):
            manifested.add(path)
        accepted = self.root / "live-evidence/accepted"
        work_result = self.root / "live-evidence/mac-observed"
        if work_result.exists():
            for name in LIVE_FILES:
                path = work_result / name
                if path.is_file():
                    manifested.add(path)
        if accepted.exists():
            for name in ("validation.json", "approved-pins.json", "evidence/mac-claude-result.json",
                         "evidence/evidence.sha256"):
                manifested.add(accepted / name)
        output = self.root / "evidence.sha256"
        temp = output.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8") as file:
            for path in sorted(manifested):
                file.write(f"{sha(path)}  {path.relative_to(self.root)}\n")
        temp.replace(output)
        self.state["evidence_manifest_sha256"] = sha(output)
        ready = all(self.state["criteria"].get(f"FM-{i:02}", {}).get("status") == "PASS"
                    for i in range(1, 6))
        failed = any(item["status"] == "FAIL" for item in self.state["criteria"].values())
        self.criterion("FM-06", "PASS" if ready else "BLOCKED", output, note,
                       reason=None if ready else "Handoff is staged but required live evidence did not pass.")
        self.state["phase"] = "complete"
        self.state["status"] = "PASS" if ready else ("FAIL" if failed else "BLOCKED")
        self.save()
        return 0 if ready else (1 if failed else 2)

    def execute(self, attachment=None, review=None, artifact=None, previous=None):
        criterion = {"freeze": "FM-01", "hosts": "FM-01", "pair": "FM-01",
                     "three-cell-workflow": "FM-02", "enforcement": "FM-03", "retention": "FM-04",
                     "live-evidence": "FM-05", "handoff": "FM-06"}
        try:
            self.stage()
            hosts = self.retained_hosts(previous) if previous is not None else self.hosts()
            self.state["phase"] = "pair"
            archives = self.archives(hosts)
            verifier = self.cryptographic_pair(hosts)
            self.criterion("FM-01", "PASS", self.root / "pair")
            self.verify_functional(hosts)
            self.verify_live(verifier, archives, attachment, review, artifact)
            return self.handoff(hosts)
        except Transport as exc:
            self.state["message"] = str(exc)
            self.state["status"] = "BLOCKED"
            self.criterion(criterion[self.state["phase"]], "BLOCKED", reason=str(exc))
            return 2
        except (Failure, OSError, ValueError, KeyError, tarfile.TarError) as exc:
            self.state["message"] = str(exc)
            self.state["status"] = "FAIL"
            self.criterion(criterion[self.state["phase"]], "FAIL", reason=str(exc))
            return 1


def valid_mac_cache(value):
    path = Path(value)
    if (not re.fullmatch(r"target/[A-Za-z0-9_./-]+", value) or ".." in path.parts
            or path.is_absolute() or value != path.as_posix()):
        raise argparse.ArgumentTypeError("use a canonical project-relative target/... directory")
    return value


def valid_mac_ssh_host(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", value):
        raise argparse.ArgumentTypeError("expected user@hostname or an SSH alias")
    return value


def valid_mac_ssh_port(value):
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError("expected an SSH port between 1 and 65535")
    return int(value)


def digest_arg(value):
    if not DIGEST.fullmatch(value):
        raise argparse.ArgumentTypeError("expected lowercase SHA-256")
    return value


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="create a private, fresh two-host batch")
    run.add_argument("directory", type=Path)
    run.add_argument("--source-sha256", type=digest_arg)
    run.add_argument("--linux-cache", type=Path)
    run.add_argument("--mac-cache", type=valid_mac_cache)
    run.add_argument("--mac-ssh-host", type=valid_mac_ssh_host, required=True)
    run.add_argument("--mac-ssh-port", type=valid_mac_ssh_port, default=22)
    run.add_argument("--max-attempts", type=int, choices=(1, 2, 3), default=2)
    run.add_argument("--approved-work-claude-org", help="explicitly approved work Claude UUID")
    run.add_argument("--mac-claude-assignment", help="fresh numerical synthetic Assignment ID")
    for command in ("resume", "status", "attach-live"):
        item = sub.add_parser(command)
        item.add_argument("directory", type=Path)
        if command == "attach-live":
            item.add_argument("evidence", type=Path)
            item.add_argument("--approved-review-sha256", type=digest_arg, required=True)
            item.add_argument("--approved-artifact-sha256", type=digest_arg, required=True)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse(argv)
    os.umask(0o077)
    path = args.directory.absolute()
    try:
        if args.command == "run":
            need(sys.platform == "linux" and os.uname().machine == "x86_64", "run on Linux x86-64")
            source = args.source_sha256
            if source is None:
                source = subprocess.check_output(
                    ("/bin/bash", REPO / "ops/package-synthetic.sh", "source-id"), text=True).strip()
            need(DIGEST.fullmatch(source), "invalid selected source")
            seed = args.linux_cache
            if seed is not None:
                need(seed.is_dir() and not seed.is_symlink(), "invalid Linux cache")
                seed = seed.resolve()
            org, assignment = args.approved_work_claude_org, args.mac_claude_assignment
            need((org is None and assignment is None) or
                 (org and assignment and WORK_ORG.fullmatch(org) and ASSIGNMENT.fullmatch(assignment)
                  and org != "00000000-0000-0000-0000-000000000000"),
                 "automatic work Claude requires both a canonical organization UUID and a fresh numerical Assignment")
            path.mkdir(mode=0o700)
            write_json(path / "config.json", {"token": secrets.token_hex(12), "source_sha256": source,
                       "linux_cache": str(seed) if seed else None, "mac_cache": args.mac_cache,
                       "mac_ssh_host": args.mac_ssh_host, "mac_ssh_port": args.mac_ssh_port,
                       "max_attempts": args.max_attempts, "coordinator_sha256": sha(Path(__file__)),
                       "work_org": org, "work_assignment": assignment})
        need(path.is_dir() and not path.is_symlink(), "expected a private batch directory")
        path = path.resolve()
        metadata = path.stat()
        need(metadata.st_uid == os.getuid() and stat.S_IMODE(metadata.st_mode) == 0o700,
             "batch directory must be owned by the caller and mode 0700")
        if args.command == "status":
            print((path / "result.json").read_text(encoding="utf-8"), end="")
            return 0
        lock = path / ".coordinator.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Failure("another coordinator is already processing this batch") from exc
            config = json.loads((path / "config.json").read_text())
            need(config["coordinator_sha256"] == sha(Path(__file__)), "resume with the exact original coordinator")
            need(re.fullmatch(r"[0-9a-f]{24}", config["token"]) and
                 DIGEST.fullmatch(config["source_sha256"]) and config["max_attempts"] in (1, 2, 3),
                 "invalid saved configuration")
            if config.get("mac_cache"):
                valid_mac_cache(config["mac_cache"])
            valid_mac_ssh_host(config.get("mac_ssh_host"))
            need(type(config.get("mac_ssh_port")) is int, "invalid saved Mac SSH port")
            valid_mac_ssh_port(config["mac_ssh_port"])
            org, assignment = config.get("work_org"), config.get("work_assignment")
            need((org is None and assignment is None) or
                 (org and assignment and WORK_ORG.fullmatch(org) and ASSIGNMENT.fullmatch(assignment)
                  and org != "00000000-0000-0000-0000-000000000000"), "invalid saved work scope")
            if args.command == "attach-live":
                previous = json.loads((path / "result.json").read_text())
                need(all(previous.get("criteria", {}).get(f"FM-{i:02}", {}).get("status") == "PASS"
                         for i in range(1, 5)), "finish the paired synthetic run before attaching live evidence")
                need(previous.get("criteria", {}).get("FM-05", {}).get("status") != "PASS",
                     "previously accepted live evidence is immutable")
            run = Batch(path, config)
            result = (run.execute(args.evidence.absolute(), args.approved_review_sha256,
                                  args.approved_artifact_sha256, previous=previous)
                      if args.command == "attach-live" else run.execute())
            print(f"{run.state['status']} | {run.state['phase']} | {path / 'result.json'}")
            return result
    except (Failure, OSError, ValueError, argparse.ArgumentTypeError, subprocess.CalledProcessError) as exc:
        print(f"functional-mvp.sh: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
