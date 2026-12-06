#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ ${1:-} == --installed-evidence ]]; then
    if [[ $# != 3 || $2 != /* || ! -x $2 || $3 != /* ]]; then
        printf 'Usage: %s --installed-evidence ABSOLUTE_INSTALLED_AREA51 NEW_ABSOLUTE_EVIDENCE_DIRECTORY\n' "$0" >&2
        exit 2
    fi
    area51=$2
    mkdir -m 0700 -- "$3"
    evidence=$(cd -- "$3" && pwd -P)
    phase=setup
    workspace=
    finish_evidence() {
        local result=$?
        if [[ -n $workspace ]] && ! rm -rf -- "$workspace"; then
            phase=cleanup
            result=1
        fi
        printf '%s\n' "$phase" > "$evidence/final-phase"
        printf '%s\n' "$result" > "$evidence/exit-status.tmp"
        if ! python3 -I - "$evidence" > "$evidence/evidence.sha256.tmp" <<'PY'
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
names = (
    "cli-sha256", "controls.log", "exit-status", "final-phase",
    "ledger-summary.json", "loss.result.log", "reference-pins.sha256", "win.result.log",
)
for name in names:
    path = root / ("exit-status.tmp" if name == "exit-status" else name)
    if path.is_file():
        print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}")
PY
        then
            rm -f -- "$evidence/evidence.sha256.tmp"
            if [[ $result == 0 ]]; then
                printf 'manifest\n' > "$evidence/final-phase"
                printf '1\n' > "$evidence/exit-status.tmp"
                result=1
            fi
        else
            mv -- "$evidence/evidence.sha256.tmp" "$evidence/evidence.sha256"
        fi
        mv -- "$evidence/exit-status.tmp" "$evidence/exit-status"
        exit "$result"
    }
    trap finish_evidence EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    ops=$(cd -- "$(dirname -- "$0")" && pwd -P)
    workspace=$(mktemp -d /tmp/a51-three-locks-smoke.XXXXXXXX)
    phase=reference-pins
    python3 -I - "$ops/../fixtures/three-locks/director/reference" "$workspace/reference" "$evidence" "$area51" \
        > "$evidence/controls.log" 2>&1 <<'PY'
import hashlib
import pathlib
import sys

reference, staged, evidence, binary = map(pathlib.Path, sys.argv[1:])
pins = (reference / "pins.sha256").read_bytes()
entries = [tuple(line.split("  ", 1)) for line in pins.decode("ascii").splitlines()]
if [name for _, name in entries] != ["src/puzzles.rs", "src/rules.rs", "src/terminal.rs"]:
    raise SystemExit("Three Locks reference pin inventory differs.")
(staged / "src").mkdir(parents=True)
for expected, name in entries:
    source = reference / name
    if source.is_symlink() or not source.is_file():
        raise SystemExit(f"Expected a plain Three Locks reference file: {name}")
    with source.open("rb") as stream:
        contents = stream.read(4097)
    if not 1 <= len(contents) <= 4096 or hashlib.sha256(contents).hexdigest() != expected:
        raise SystemExit(f"Three Locks reference does not match its pin: {name}")
    (staged / name).write_bytes(contents)
(evidence / "reference-pins.sha256").write_bytes(pins)
digest = hashlib.sha256()
with binary.open("rb") as stream:
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
(evidence / "cli-sha256").write_text(digest.hexdigest() + "\n")
PY
    phase=controls
    env -i PATH="$PATH" LC_ALL=C /bin/bash "$0" "$area51" "$workspace/pilot" "$workspace/reference" 51 \
        2>&1 | tee -a "$evidence/controls.log"
    phase=receipts
    for name in win loss; do
        cp -- "$workspace/pilot/control/$name.result.log" "$evidence/$name.result.log"
    done
    python3 -I - "$workspace/pilot/state/disclosures.sqlite3" > "$evidence/ledger-summary.json" <<'PY'
import json
import pathlib
import sqlite3
import sys

with sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True) as db:
    if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise SystemExit("Three Locks ledger integrity check failed.")
    counts = {
        "completed_artifacts": db.execute("SELECT COUNT(*) FROM completed_artifacts").fetchone()[0],
        "oracle_passes": db.execute(
            "SELECT COUNT(*) FROM repository_assembly_oracle_results WHERE outcome = 'oracle-pass'"
        ).fetchone()[0],
        "inference_requests": db.execute("SELECT COUNT(*) FROM inference_requests").fetchone()[0],
    }
    if counts != {"completed_artifacts": 3, "oracle_passes": 2, "inference_requests": 0}:
        raise SystemExit(f"Unexpected Three Locks ledger counts: {counts}")
    print(json.dumps(counts, sort_keys=True))
PY
    phase=complete
    exit 0
fi

if [[ ($# != 3 && $# != 4) || $1 != /* || ! -x $1 || $2 != /* || $3 != /* ]]; then
    printf 'Usage: %s ABSOLUTE_INSTALLED_AREA51 NEW_ABSOLUTE_PILOT_DIRECTORY ABSOLUTE_TRUSTED_REFERENCE_CHECKOUT [DIRECTOR_SEED]\n' "$0" >&2
    exit 2
fi

area51=$1
ops=$(cd -- "$(dirname -- "$0")" && pwd -P)
references=$(cd -- "$3/src" && pwd -P)
pilot=$(python3 -I - "$ops/.." "$2" <<'PY'
import pathlib
import sys

repo, output = (pathlib.Path(value).resolve() for value in sys.argv[1:])
if output == repo or repo in output.parents or not output.parent.is_dir():
    raise SystemExit('Use a new pilot directory under an existing parent outside the checkout.')
print(output)
PY
)
bash "$ops/prepare-three-locks.sh" "$area51" "$pilot"
state="$pilot/state"
checkout="$pilot/checkout"
mkdir -m 0700 -- "$pilot/control"
control="$pilot/control"

# These inputs are held by the Director. Reference replacements and Oracle
# challenges are not added to a worker's source grants or checkout.
python3 -I - "$pilot" "$references" "${4:-}" <<'PY'
import hashlib
import json
import pathlib
import secrets
import sys

pilot, references = map(pathlib.Path, sys.argv[1:3])
control = pilot / 'control'
checkout = pilot / 'checkout'
arg = sys.argv[3]
if arg and not (arg.isascii() and arg.isdecimal() and len(arg) <= 20):
    raise SystemExit('Expected an unsigned decimal Director seed.')
seed = secrets.randbits(64) if not arg else int(arg)
if seed > (1 << 64) - 1:
    raise SystemExit('Director seed exceeds the unsigned 64-bit bound.')

def save(name, value):
    (control / name).write_text(json.dumps(value) + '\n', encoding='utf-8')

def digest(value):
    return hashlib.sha256(value).hexdigest()

bases = {}
for module in ('rules', 'puzzles', 'terminal'):
    filename = f'{module}.rs'
    source = references / filename
    if not source.is_file() or source.is_symlink():
        raise SystemExit(f'Trusted reference must be a plain file: {filename}')
    with source.open('rb') as stream:
        replacement = stream.read(4097)
    if not 1 <= len(replacement) <= 4096 or b'\0' in replacement:
        raise SystemExit(f'Trusted reference is outside replacement bounds: {filename}')
    replacement.decode('utf-8')
    bases[f'src/{filename}'] = digest((checkout / 'src' / filename).read_bytes())
    (control / filename).write_bytes(replacement)
save('checkout-bases.json', bases)

child = json.loads((pilot / 'rules.assignment.json').read_bytes())
child['assignment'] = 704
child['brief'] = 'Check only the approved Rules source receipt. Finish this bounded check without producing an artifact.'
child['inputs'] = [source for source in child['inputs'] if source['path'] == 'src/rules.rs']
save('child.assignment.json', child)

recipient = json.loads((pilot / 'terminal.assignment.json').read_bytes())
recipient['assignment'] = 705
recipient['brief'] = 'Acknowledge only the exact approved Rules excerpt in this Terminal check. Produce no artifact.'
save('clearance-recipient.assignment.json', recipient)

save('harness.sources.json', {
    'program': 'ThreeLocks', 'cell': 'Rules',
    'files': [{'path': 'src/main.rs', 'name': 'main.rs', 'revision': 1}],
})

# This reproduces the public puzzle arithmetic independently of the tested
# binary and artifacts. Exact results come from fixed transcript expectations.
mask = (1 << 64) - 1
def answer(value):
    mixed = (value * 6364136223846793005 + 1442695040888963407) & mask
    return f'{(mixed >> 32) % 1000:03d}'.encode('ascii')

for offset in range(1, 4097):
    win_seed = (seed + offset) & mask
    a, repeat, b = answer(win_seed)
    if a == repeat != b:
        break
else:
    raise SystemExit('Could not select a repeated-digit challenge from the Director seed.')

winning = b'1 2\n\xff02\n' + bytes([b, a, a, 10, b, b, b, 10, a, a, b, 13, 10])
expected_win = (
    b'Three Locks\n'
    b'Guess 1/6:\nEnter exactly three ASCII digits.\n'
    b'Guess 1/6:\nEnter exactly three ASCII digits.\n'
    b'Guess 1/6:\nExact: 1 | Misplaced: 2\n'
    b'Guess 2/6:\nExact: 1 | Misplaced: 0\n'
    b'Guess 3/6:\nExact: 3 | Misplaced: 0\nUnlocked.\n'
)
secret = answer(seed)
miss = next(digit for digit in b'0123456789' if digit not in secret)
losing = (bytes([miss]) * 3 + b'\n') * 6 + secret + b'\n'
expected_loss = b'Three Locks\n' + b''.join(
    f'Guess {attempt}/6:\nExact: 0 | Misplaced: 0\n'.encode('ascii') for attempt in range(1, 7)
) + b'Locked.\n'
cases = {}
for name, challenge, stdin, expected in (
    ('win', win_seed, winning, expected_win), ('loss', seed, losing, expected_loss),
):
    cases[name] = {
        'argv': [str(challenge)], 'stdin': list(stdin),
        'expected_stdout_bytes': len(expected), 'expected_stdout_sha256': digest(expected),
        'expected_exit': 0,
    }
    (control / f'{name}.expected-stdout').write_bytes(expected)
save('oracle-cases.json', cases)
PY

reject() {
    local log=$1 expected=$2
    shift 2
    if "$@" > "$log" 2>&1 || ! grep -Fxq "area51: $expected" "$log"; then
        printf 'Expected exact rejection in %s\n' "$log" >&2
        return 1
    fi
}

for module in rules puzzles terminal; do
    "$area51" assign repository-approve "$state" "$pilot/$module.assignment.json" "$pilot/$module.assignment.review"
done
"$area51" assign repository-preview "$state" "$control/child.assignment.json" > "$control/child.assignment.review"
"$area51" assign repository-approve "$state" "$control/child.assignment.json" "$control/child.assignment.review"
reject "$control/commission-sibling-denial.log" 'repository Commission requires a same-Cell child with an exact input subset' \
    "$area51" commission repository-preview "$state" 701 702
"$area51" commission repository-preview "$state" 701 704 > "$control/commission.review"
"$area51" commission repository-approve "$state" 701 704 "$control/commission.review"
reject "$control/commission-direct-child-denial.log" 'a Commission-only assignment requires its authorized parent execution' \
    "$area51" poc repository-native "$state" 704 "$control/rules.rs"

for pair in '701 rules' '702 puzzles' '703 terminal'; do
    read -r assignment module <<< "$pair"
    args=( "$state" "$assignment" "$control/$module.rs" )
    if [[ $module == rules ]]; then args+=( --child 704 ); fi
    "$area51" poc repository-native "${args[@]}" > "$control/$module.native.log" 2>&1
    execution=$(sed -nE 's/^Repository execution ([1-9][0-9]*) published .*/\1/p' "$control/$module.native.log")
    [[ $execution =~ ^[1-9][0-9]*$ ]]
    printf '%s\n' "$execution" > "$control/$module.execution"
    "$area51" source checkout-patch "$state" "$checkout" "$execution" > "$control/$module.patch.json"
done
reject "$control/commission-replay-denial.log" 'repository child launch budget exhausted' \
    "$area51" poc repository-native "$state" 701 "$control/rules.rs" --child 704

# main.rs is separately reviewed for Assembly only and never added to a worker
# Assignment. The common contract revision was already published by prepare.
"$area51" source checkout-preview "$state" "$checkout" "$control/harness.sources.json" > "$control/harness.sources.review"
"$area51" source checkout-approve "$state" "$checkout" "$control/harness.sources.json" "$control/harness.sources.review"
python3 -I - "$control" <<'PY'
import json
import pathlib
import secrets
import sys
import time

root = pathlib.Path(sys.argv[1])
cases = json.loads((root / 'oracle-cases.json').read_bytes())
release = {
    'source_execution': int((root / 'rules.execution').read_bytes()),
    'recipient_assignment': 705, 'first_line': 1, 'line_count': 1,
    'purpose': 'Verify one bounded Rules excerpt in a separate Terminal check',
    'expires_at': int(time.time()) + 300,
}
(root / 'clearance.draft.json').write_text(json.dumps(release) + '\n')
inputs = [
    {'path': f'src/{module}.rs', 'cell': 'Rules', 'name': f'{module}.rs', 'revision': 1}
    for module in ('contract', 'main')
]
inputs.extend(
    {'path': f'src/{module}.rs', 'execution': int((root / f'{module}.execution').read_bytes())}
    for module in ('puzzles', 'rules', 'terminal')
)
for name, oracle in cases.items():
    draft = {
        'program': 'ThreeLocks', 'nonce': secrets.token_hex(16), 'expires_at': int(time.time()) + 900,
        'entry': 'src/main.rs', 'inputs': inputs, 'oracle': oracle,
    }
    (root / f'{name}.assembly.json').write_text(json.dumps(draft) + '\n')
    if name == 'win':
        # The public contract is published with identical bytes in all three
        # Cells. Crossing its origin preserves the guest plan, not the review.
        crossed_source = [{**item, 'cell': 'Puzzles'} if item['path'] == 'src/contract.rs' else item
                          for item in inputs]
        (root / 'win.crossed-source.json').write_text(json.dumps({**draft, 'inputs': crossed_source}) + '\n')
        wrong_output = [{**item, 'path': 'src/wrong.rs'} if item['path'] == 'src/rules.rs' else item
                        for item in inputs]
        wrong_output.sort(key=lambda item: item['path'])
        (root / 'win.wrong-output.json').write_text(json.dumps({**draft, 'inputs': wrong_output}) + '\n')
    draft['oracle'] = {**oracle, 'expected_stdout_sha256': '0' * 64}
    (root / f'{name}.changed.json').write_text(json.dumps(draft) + '\n')
PY

"$area51" assign repository-preview "$state" "$control/clearance-recipient.assignment.json" > "$control/clearance-recipient.assignment.review"
"$area51" assign repository-approve "$state" "$control/clearance-recipient.assignment.json" "$control/clearance-recipient.assignment.review"
"$area51" clearance repository-preview "$state" "$control/clearance.draft.json" > "$control/clearance.review"
"$area51" clearance repository-approve "$state" "$control/clearance.draft.json" "$control/clearance.review" > "$control/clearance.approval.log"
release_id=$(sed -nE 's/^Approved repository Clearance ([1-9][0-9]*) for one synthetic guest-only delivery\.$/\1/p' "$control/clearance.approval.log")
[[ $release_id =~ ^[1-9][0-9]*$ ]]
printf '%s\n' "$release_id" > "$control/clearance.approval"
reject "$control/clearance-wrong-recipient-denial.log" 'repository Clearance selects a different recipient Assignment' \
    "$area51" clearance repository-check "$state" 703 "$release_id"
"$area51" clearance repository-check "$state" 705 "$release_id" > "$control/clearance.check.log" 2>&1
recipient=$(sed -nE "s/^Repository Clearance $release_id acknowledged by execution ([1-9][0-9]*) after exact guest echo and worker reap\. No artifact was published\.$/\1/p" "$control/clearance.check.log")
[[ $recipient =~ ^[1-9][0-9]*$ ]]
printf '%s\n' "$recipient" > "$control/clearance.execution"
reject "$control/clearance-replay-denial.log" 'repository Clearance requires a fresh recipient without alternate grants' \
    "$area51" clearance repository-check "$state" 705 "$release_id"

for name in win loss; do
    "$area51" integrate repository-preview "$state" "$control/$name.assembly.json" > "$control/$name.assembly.review"
    if [[ $name == win ]]; then
        "$area51" integrate repository-preview "$state" "$control/win.crossed-source.json" > "$control/win.crossed-source.review"
        python3 -I - "$control/win.assembly.review" "$control/win.crossed-source.review" <<'PY'
import json
import pathlib
import sys

expected, crossed = (json.loads(pathlib.Path(path).read_bytes()) for path in sys.argv[1:])
one, = [item["origin"] for item in expected["inputs"] if item["path"] == "src/contract.rs"]
two, = [item["origin"] for item in crossed["inputs"] if item["path"] == "src/contract.rs"]
if (expected == crossed or expected["plan_sha256"] != crossed["plan_sha256"]
        or one["sha256"] != two["sha256"] or (one["cell"], two["cell"]) != ("Rules", "Puzzles")):
    raise SystemExit("Expected byte-identical Assembly plans with distinct contract Cell provenance.")
print("Confirmed equal guest plans with distinct approved-source Cell provenance.")
PY
        reject "$control/win.crossed-source-approve.log" 'Repository Assembly approval differs from current exact review' \
            "$area51" integrate repository-approve "$state" "$control/win.crossed-source.json" "$control/win.assembly.review"
    fi
    "$area51" integrate repository-approve "$state" "$control/$name.assembly.json" "$control/$name.assembly.review" > "$control/$name.approval.log"
    approval=$(sed -nE 's/^Approved Repository Assembly ([1-9][0-9]*)\.$/\1/p' "$control/$name.approval.log")
    [[ $approval =~ ^[1-9][0-9]*$ ]]
    printf '%s\n' "$approval" > "$control/$name.approval"
    reject "$control/$name.changed-denial.log" 'exact live Repository Assembly approval is unavailable' \
        "$area51" integrate repository-run "$state" "$control/$name.changed.json" "$approval"
    if [[ $name == win ]]; then
        reject "$control/win.crossed-source-run.log" 'exact live Repository Assembly approval is unavailable' \
            "$area51" integrate repository-run "$state" "$control/win.crossed-source.json" "$approval"
        reject "$control/win.wrong-output.log" 'Repository Assembly artifact differs from its exact Program or output path' \
            "$area51" integrate repository-run "$state" "$control/win.wrong-output.json" "$approval"
        cat -- "$control/win.crossed-source-approve.log" "$control/win.crossed-source-run.log" "$control/win.wrong-output.log"
    fi
    "$area51" integrate repository-run "$state" "$control/$name.assembly.json" "$approval" > "$control/$name.assembly.log" 2>&1
    run=$(sed -nE 's/^Repository Assembly run ([1-9][0-9]*) \| Director-verified transcript pass$/\1/p' "$control/$name.assembly.log")
    [[ $run =~ ^[1-9][0-9]*$ ]]
    printf '%s\n' "$run" > "$control/$name.run"
    "$area51" integrate repository-result "$state" "$run" > "$control/$name.result.log"
    reject "$control/$name.replay-denial.log" 'Repository Assembly approval is already consumed' \
        "$area51" integrate repository-run "$state" "$control/$name.assembly.json" "$approval"
done

python3 -I - "$pilot" <<'PY'
import base64
import hashlib
import json
import pathlib
import sqlite3
import sys

pilot = pathlib.Path(sys.argv[1])
control, state, checkout = (pilot / name for name in ('control', 'state', 'checkout'))
bases = json.loads((control / 'checkout-bases.json').read_bytes())
cases = json.loads((control / 'oracle-cases.json').read_bytes())

def digest(data):
    return hashlib.sha256(data).hexdigest()

def integer(name):
    return int((control / name).read_bytes())

def require(condition, error):
    if not condition:
        raise SystemExit(error)

database = (state / 'disclosures.sqlite3').as_uri() + '?mode=ro'
with sqlite3.connect(database, uri=True) as db:
    ancestry = db.execute('''
        SELECT c.parent_execution, child.id, child.assignment, parent_run.outcome, child_run.outcome,
               parent_run.effective_expires_at, child_run.effective_expires_at
        FROM commissions c JOIN executions child ON child.id = c.child_execution
        JOIN director_execution_runs parent_run ON parent_run.execution = c.parent_execution
        JOIN director_execution_runs child_run ON child_run.execution = child.id
    ''').fetchall()
    require(len(ancestry) == 1, 'Expected one separately registered Commission child.')
    parent, child, assignment, parent_outcome, child_outcome, parent_expiry, child_expiry = ancestry[0]
    require((parent, assignment, parent_outcome, child_outcome) ==
            (integer('rules.execution'), 704, 'completed', 'completed') and parent != child
            and child_expiry <= parent_expiry, 'Unexpected Commission ancestry or terminal receipt.')
    require(f'Repository check execution {child} completed for parent execution {parent} without an artifact.'
            in (control / 'rules.native.log').read_text().splitlines(), 'Missing child completion statement.')
    child_receipts = db.execute('''
        SELECT program, cell, path, revision, lower(hex(digest)), acknowledged_at IS NOT NULL
        FROM repository_source_disclosures WHERE execution = ?
    ''', (child,)).fetchall()
    require(child_receipts == [('ThreeLocks', 'Rules', 'src/rules.rs', 1, bases['src/rules.rs'], 1)],
            'Child did not acknowledge exactly the approved subset.')
    require(db.execute('SELECT execution FROM completed_artifacts WHERE execution = ?', (child,)).fetchone() is None,
            'Check child published an artifact.')
    require(db.execute('SELECT COUNT(*) FROM executions WHERE assignment = 704').fetchone() == (1,),
            'Expected one child execution across direct and replay denials.')
    require(db.execute('''
        SELECT requested_assignment, reason FROM director_commission_denials
    ''').fetchall() == [(704, 'budget-exhausted')], 'Expected one durable child-budget denial.')
    require(db.execute('SELECT COUNT(*) FROM completed_artifacts').fetchone() == (3,),
            'Unexpected artifact from a denial or an unfinished run.')
    require(db.execute('SELECT COUNT(*) FROM director_execution_runs').fetchone() == (6,),
            'Unexpected additional Native execution or missing check or replay outcome.')
    for module in ('rules', 'puzzles', 'terminal'):
        execution = integer(f'{module}.execution')
        path = f'src/{module}.rs'
        patch = json.loads((control / f'{module}.patch.json').read_bytes())
        old = (checkout / path).read_bytes()
        replacement = (control / f'{module}.rs').read_bytes()
        require(digest(old) == bases[path] and patch['old_contents'].encode() == old
                and patch['path'] == path and patch['revision'] == 2
                and patch['new_contents'].encode() == replacement and patch['replacement_sha256'] == digest(replacement),
                f'Unexpected reviewed {module} artifact or checkout mutation.')
        require(db.execute('''SELECT program, cell FROM artifact_cell_restrictions WHERE execution = ?''',
                           (execution,)).fetchall() == [('ThreeLocks', module.capitalize())],
                f'Unexpected {module} artifact scope.')

    approval, recipient = integer('clearance.approval'), integer('clearance.execution')
    rules = (control / 'rules.rs').read_bytes()
    first_line, terminator, _ = rules.partition(b'\n')
    payload_sha = digest(first_line + terminator)
    rows = db.execute('''
        SELECT r.id, r.source_execution, lower(hex(r.source_digest)), r.recipient_assignment,
               r.first_line, r.line_count, lower(hex(r.review_digest)), a.recipient_execution,
               lower(hex(a.payload_digest)), a.acknowledged_at IS NOT NULL, e.assignment, d.outcome
        FROM repository_clearance_reviews r JOIN repository_clearance_attempts a ON a.approval = r.id
        JOIN executions e ON e.id = a.recipient_execution
        JOIN director_execution_runs d ON d.execution = e.id
    ''').fetchall()
    review = (control / 'clearance.review').read_bytes()
    require(rows == [(approval, integer('rules.execution'), digest(rules), 705, 1, 1, digest(review),
                     recipient, payload_sha, 1, 705, 'completed')], 'Unexpected Clearance attempt or receipt.')
    require(f'Payload SHA-256 {payload_sha}' in review.decode().splitlines(),
            'Clearance review does not bind the exact first line.')
    require(db.execute('''SELECT program, cell FROM execution_cell_restrictions
                          WHERE execution = ? ORDER BY program, cell''', (recipient,)).fetchall() ==
            [('ThreeLocks', 'Rules'), ('ThreeLocks', 'Terminal')], 'Unexpected Clearance recipient restrictions.')
    require(db.execute('SELECT execution FROM completed_artifacts WHERE execution = ?', (recipient,)).fetchone() is None,
            'Clearance check published an artifact.')

    require(db.execute('SELECT COUNT(*) FROM repository_assembly_runs').fetchone() == (2,),
            'Expected one fresh Assembly per Oracle case across all denials.')
    for name, case in cases.items():
        approval, run = integer(f'{name}.approval'), integer(f'{name}.run')
        expected = (control / f'{name}.expected-stdout').read_bytes()
        require(len(expected) == case['expected_stdout_bytes'] and digest(expected) == case['expected_stdout_sha256'],
                f'Private expected transcript changed for {name}.')
        reviewed = json.loads((control / f'{name}.assembly.review').read_bytes())['oracle']
        stdin = bytes(case['stdin'])
        require(reviewed['argv_escaped'] == case['argv'] and reviewed['stdin_bytes'] == len(stdin)
                and base64.b64decode(reviewed['stdin_base64'], validate=True) == stdin
                and reviewed['stdin_sha256'] == digest(stdin)
                and reviewed['expected_stdout_bytes'] == len(expected)
                and reviewed['expected_stdout_sha256'] == digest(expected)
                and reviewed['expected_exit'] == 0 and reviewed['expected_stderr'] == 'empty',
                f'Exact {name} Director Oracle review differs from the private expectation.')
        observed = db.execute('''
            SELECT r.approval, r.phase, r.receipt_digest = a.plan_digest, r.finished_at IS NOT NULL,
                   o.outcome, o.stdout_len, lower(hex(o.stdout_sha256)), o.exit_code, o.stderr_empty
            FROM repository_assembly_runs r JOIN repository_assembly_approvals a ON a.id = r.approval
            JOIN repository_assembly_oracle_results o ON o.run = r.id WHERE r.id = ?
        ''', (run,)).fetchone()
        require(observed == (approval, 2, 1, 1, 'oracle-pass', len(expected), digest(expected), 0, 1),
                f'Missing exact terminal Oracle observation for {name}.')
        require((control / f'{name}.result.log').read_text() ==
                f'Repository Assembly run {run} | Director-verified transcript pass\n'
                f'Observed stdout bytes {len(expected)} | SHA-256 {digest(expected)} | exit 0 | stderr empty true\n',
                f'Unexpected reopened Oracle result for {name}.')

    require(db.execute('SELECT COUNT(*) FROM inference_requests').fetchone() == (0,),
            'Synthetic verification must send no inference requests.')
    scratch_names = [row[0] for row in db.execute('''
        SELECT scratch FROM director_execution_runs UNION ALL SELECT scratch FROM repository_assembly_runs
    ''')]
    require(len(scratch_names) == len(set(scratch_names)) and all(scratch_names)
            and all(not any(state.rglob(scratch)) for scratch in scratch_names)
            and not list((state / 'worker-runs').glob('a51-*')),
            'Worker scratch was retained or reused.')
print('Three Locks synthetic controls passed: exact Commission and Clearance receipts, restricted scopes and replay denials, and two Director-verified isolated transcripts.')
PY
