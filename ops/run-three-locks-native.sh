#!/usr/bin/env bash
set -euo pipefail
umask 077

puzzles_terminal_only=false
if [[ ${1:-} == --puzzles-terminal-only ]]; then
    puzzles_terminal_only=true
    shift
fi
if [[ $# == 6 && $6 == --puzzles-terminal-only && $puzzles_terminal_only == false ]]; then
    puzzles_terminal_only=true
    set -- "$1" "$2" "$3" "$4" "$5"
fi
if [[ ($# != 5 && $# != 6) || ($puzzles_terminal_only == true && $# != 5) ||
      $(uname -s) != Linux || $(uname -m) != x86_64 || $1 != /* || ! -x $1 || $2 != /* || $3 != /* ]]; then
    printf 'Usage on Linux x86-64: %s ABSOLUTE_AREA51 NEW_ABSOLUTE_PILOT_DIRECTORY ABSOLUTE_PROFILES PROFILE PRIOR_REVIEW [RULES_REMAINING_REQUESTS | --puzzles-terminal-only]\n' "$0" >&2
    exit 2
fi

area51=$1
profiles=$3
profile=$4
previous_review=$5
rules_requests=${6:-3}
initial_tokens=8192
[[ $rules_requests == 2 || $rules_requests == 3 ]]
account=$(grep '^Account ' "$previous_review")
[[ -n $account ]]
ops=$(cd -- "$(dirname -- "$0")" && pwd -P)
bash "$ops/prepare-three-locks.sh" "$area51" "$2"
pilot=$(cd -- "$2" && pwd -P)
state="$pilot/state"

# Bind the entire baseline, including files that never appear in an emitted patch.
python3 -I - "$pilot" > "$pilot/checkout-baseline.json" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

checkout = Path(sys.argv[1]) / "checkout"
files = {}
for path in checkout.rglob("*"):
    assert not path.is_symlink()
    name = path.relative_to(checkout).as_posix()
    if path.is_dir():
        files[name] = None
    else:
        assert path.is_file()
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(files, sort_keys=True))
PY

rows=('701 rules Rules' '702 puzzles Puzzles' '703 terminal Terminal')
if "$puzzles_terminal_only"; then rows=('702 puzzles Puzzles' '703 terminal Terminal'); fi

review_role() {
    local cell=$1 module=$2
    shift 2
    "$area51" assign repository-approve "$state" "$pilot/$module.assignment.json" "$pilot/$module.assignment.review" || return
    "$area51" auth repository-inference-preview "$@" > "$pilot/$module.recipient.review" || return
    [[ $(grep '^Account ' "$pilot/$module.recipient.review") == "$account" ]] ||
        { printf 'Reviewed account differs for %s.\n' "$cell" >&2; return 1; }
    grep -Fxq 'Model "gpt-6.1-sol"' "$pilot/$module.recipient.review" &&
        grep -Fxq 'Destination "https://api.openai.com/v1/responses"' "$pilot/$module.recipient.review" ||
        { printf 'Reviewed model or destination differs for %s.\n' "$cell" >&2; return 1; }
    python3 -I - "$pilot" "$cell" <<'PY'
import hashlib
import json
import pathlib
import sys

pilot = pathlib.Path(sys.argv[1])
cell = sys.argv[2]
markers = json.loads((pilot / "director-canaries.json").read_bytes())
lines = (pilot / f"{cell.lower()}.recipient.review").read_text().splitlines()
initial, = [line.removeprefix("Exact initial request ") for line in lines if line.startswith("Exact initial request ")]
stated, = [line.removeprefix("Initial request SHA-256 ") for line in lines if line.startswith("Initial request SHA-256 ")]
body = json.loads(initial)
assert hashlib.sha256(body.encode()).hexdigest() == stated, "Initial body digest differs from its review"
assert markers[cell] in body and all(marker not in body for name, marker in markers.items() if name != cell), "Unexpected first-request Cell markers"
print(f"Verified the {cell} exact initial request and approved recipient.")
PY
}

run_role() {
    local module=$1 execution
    shift
    "$area51" auth repository-inference-approve "$@" "$pilot/$module.recipient.review" || return
    if "$area51" auth repository-inference-run "$@" --accept-provider-usage-without-hard-cap > "$pilot/$module.run.log" 2>&1; then
        :
    else
        local result=$?
        printf 'Repository inference exited %s. See %s.run.log.\n' "$result" "$module" >&2
        return "$result"
    fi
    execution=$(grep -oE '^Repository execution [0-9]+ published' "$pilot/$module.run.log" | awk '{print $3}') ||
        { printf 'Missing recorded Repository execution. See %s.run.log.\n' "$module" >&2; return 1; }
    [[ $execution =~ ^[1-9][0-9]*$ ]] ||
        { printf 'Ambiguous Repository execution. See %s.run.log.\n' "$module" >&2; return 1; }
    "$area51" source checkout-patch "$state" "$pilot/checkout" "$execution" > "$pilot/$module.patch.json"
}

# Check first-request bodies locally before granting external disclosure.
for row in "${rows[@]}"; do
    read -r id module cell <<< "$row"
    requests=3
    if [[ $module == rules ]]; then requests=$rules_requests; fi
    args=( "$state" "$id" "$profiles" "$profile" gpt-6.1-sol "$requests" "$initial_tokens" )
    if "$puzzles_terminal_only"; then
        result=0
        review_role "$cell" "$module" "${args[@]}" > "$pilot/$module.diagnostic.log" 2>&1 || result=$?
        printf '%s\n' "$result" > "$pilot/$module.review.exit-status"
    else
        review_role "$cell" "$module" "${args[@]}"
    fi
done
if ! "$puzzles_terminal_only"; then
    printf 'Verified three exact initial requests with only the correct Cell marker and the approved recipient.\n'
fi

for row in "${rows[@]}"; do
    read -r id module cell <<< "$row"
    requests=3
    if [[ $module == rules ]]; then requests=$rules_requests; fi
    args=( "$state" "$id" "$profiles" "$profile" gpt-6.1-sol "$requests" "$initial_tokens" )
    if "$puzzles_terminal_only"; then
        result=$(< "$pilot/$module.review.exit-status")
        if [[ $result == 0 ]]; then
            run_role "$module" "${args[@]}" >> "$pilot/$module.diagnostic.log" 2>&1 || result=$?
        else
            printf 'No external request. Local review exited %s.\n' "$result" >> "$pilot/$module.diagnostic.log"
        fi
        printf '%s\n' "$result" > "$pilot/$module.exit-status"
    else
        run_role "$module" "${args[@]}"
    fi
done

usage_result=0
"$area51" auth managed-inference-usage "$state" > "$pilot/usage.log" 2>&1 || usage_result=$?
python3 -I - "$pilot" "$rules_requests" "$puzzles_terminal_only" "$usage_result" <<'PY'
import hashlib
import json
import pathlib
import sqlite3
import sys

pilot = pathlib.Path(sys.argv[1])
rules_limit = int(sys.argv[2])
selected = sys.argv[3] == "true"
baseline = json.loads((pilot / "checkout-baseline.json").read_bytes())


def verify_role(db, assignment, module):
    recipient_review = pilot / f"{module}.recipient.review"
    limit = rules_limit if module == "rules" else 3
    runs = db.execute("SELECT id FROM executions WHERE assignment = ?", (assignment,)).fetchall()
    assert len(runs) <= 1, "A role ran more than once"
    for execution, in runs:
        recorded = db.execute("""
            SELECT lower(hex(request_digest)) FROM inference_requests
            WHERE execution = ? ORDER BY id
        """, (execution,)).fetchall()
        if recorded:
            assert len(recorded) <= limit, "Request count exceeds the approved limit"
            first = recorded[0][0]
            assert f"Initial request SHA-256 {first}" in recipient_review.read_text().splitlines(), "First request differs from review"

    if selected and (pilot / f"{module}.exit-status").read_text().strip() != "0":
        raise ValueError("Role did not publish a patch through the runner")

    rows = db.execute("""
        SELECT e.id, lower(hex(a.digest)), count(i.id), count(c.request), run.scratch
        FROM executions e JOIN director_execution_runs run ON run.execution = e.id
        JOIN completed_artifacts a ON a.execution = e.id
        JOIN inference_requests i ON i.execution = e.id
        LEFT JOIN inference_completions c ON c.request = i.id
        WHERE e.assignment = ? AND run.outcome = 'completed' GROUP BY e.id
    """, (assignment,)).fetchall()
    (execution, artifact, requests, confirmed, scratch), = rows
    assert 2 <= requests <= limit and confirmed == requests, "Expected two or more confirmed requests within the approved limit"
    patch = json.loads((pilot / f"{module}.patch.json").read_bytes())
    assert patch["format"] == "area51-repository-replacement-v1" and patch["revision"] == 2, "Unexpected patch format or revision"
    assert patch["path"] == f"src/{module}.rs", "Patch is for a different output path"
    replacement = hashlib.sha256(patch["new_contents"].encode()).hexdigest()
    assert patch["replacement_sha256"] == replacement == artifact, "Patch receipt differs from the completed artifact"
    base = hashlib.sha256(patch["old_contents"].encode()).hexdigest()
    assert patch["base_sha256"] == base == baseline[patch["path"]], "Patch differs from the checkout baseline"
    receipts, = db.execute("SELECT count(*) FROM repository_source_disclosures WHERE execution = ? AND acknowledged_at IS NOT NULL", (execution,)).fetchone()
    assert receipts == 3 and not any((pilot / "state").rglob(scratch)), "Expected three source acknowledgements and clean scratch teardown"
    return f"{module}: execution {execution}, {confirmed} confirmed requests, SHA-256 {artifact}"


roles = [(702, "puzzles"), (703, "terminal")]
if not selected:
    roles.insert(0, (701, "rules"))
failed = int(sys.argv[4]) != 0
with sqlite3.connect((pilot / "state/disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    if selected:
        rules_requests, = db.execute("""
            SELECT count(*) FROM inference_requests i JOIN executions e ON i.execution = e.id
            WHERE e.assignment = 701
        """).fetchone()
        rules_approvals, = db.execute("""
            SELECT count(*) FROM inference_approvals i
            WHERE instr(CAST(i.manifest AS TEXT), char(10) || 'Assignment 701 |') > 0
               OR EXISTS (
                   SELECT 1 FROM repository_assignment_approvals r JOIN approvals a USING(assignment)
                   WHERE r.assignment = 701 AND a.capsule = i.capsule
               )
        """).fetchone()
        rules_executions, = db.execute("SELECT count(*) FROM executions WHERE assignment = 701").fetchone()
        if rules_requests or rules_approvals or rules_executions:
            failed = True
            print(f"Unexpected Rules evidence: {rules_requests} requests, {rules_approvals} recipient approvals, {rules_executions} executions.", file=sys.stderr)
        else:
            print("Verified zero Rules requests, recipient approvals and executions.")
    for assignment, module in roles:
        if not selected:
            print(verify_role(db, assignment, module))
            continue
        try:
            message = verify_role(db, assignment, module)
        except (AssertionError, KeyError, ValueError, OSError, sqlite3.Error) as error:
            failed = True
            result = 1
            message = f"{module}: verification failed: {error}"
        else:
            result = 0
        (pilot / f"{module}.verification.exit-status").write_text(f"{result}\n")
        with (pilot / f"{module}.diagnostic.log").open("a") as log:
            print(message, file=log)
        print(message)

checkout = pilot / "checkout"
actual = {}
for path in checkout.rglob("*"):
    assert not path.is_symlink()
    name = path.relative_to(checkout).as_posix()
    if path.is_dir():
        actual[name] = None
    else:
        assert path.is_file()
        actual[name] = hashlib.sha256(path.read_bytes()).hexdigest()
assert actual == baseline, "Checkout changed during the pilot"
print("Verified the checkout baseline stayed unchanged.")
if failed:
    raise SystemExit(1)
if selected:
    print("Verified the Puzzles and Terminal patches and all confirmed first-request receipts.")
else:
    print("Verified the three published patches and all confirmed first-request receipts.")
PY
