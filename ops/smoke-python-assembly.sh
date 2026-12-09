#!/usr/bin/env bash
# Verify two published Python artifacts without conflating verification and publication.
set -euo pipefail
umask 077
if [[ $# != 2 || $1 != /* || ! -x $1 || $2 != /* ]]; then
    printf 'usage: %s <absolute-installed-area51> <new-absolute-evidence-directory>\n' "$0" >&2
    exit 2
fi
bin=$1
root=$2
mkdir -m 700 -- "$root"
cd "$root"
state="$root/director"
"$bin" init "$state"
"$bin" program create "$state" "Python check qualification"
"$bin" cell create "$state" "Python check qualification" "Component"
mkdir checkout
cat > checkout/units.py <<'PY'
def grams(kg):
    return 900 * kg
PY
cat > checkout/check.py <<'PY'
import sys
from units import grams
print(f"{grams(int(sys.argv[1]))} grams")
PY
python3 -I - <<'PY'
import json
from pathlib import Path
program, cell = "Python check qualification", "Component"
Path("checkout.json").write_text(json.dumps({
    "program": program, "cell": cell, "files": [
        {"path":"check.py","name":"reviewed-check.py","revision":1},
        {"path":"units.py","name":"unit-source.py","revision":1},
    ],
}))
for assignment, rate in [(8501,1000),(8502,1100)]:
    Path(f"{assignment}.assignment").write_text(json.dumps({
        "assignment":assignment, "program":program, "cell":cell,
        "brief":"Return grams for a whole number of kilograms.",
        "output":"units.py", "output_revision":2,
        "inputs":[{"path":"units.py","name":"unit-source.py","revision":1}],
    }))
    Path(f"{assignment}.replacement").write_text(f"def grams(kg):\n    return {rate} * kg\n")
PY
"$bin" source checkout-preview "$state" "$root/checkout" "$root/checkout.json" > checkout.review
"$bin" source checkout-approve "$state" "$root/checkout" "$root/checkout.json" "$root/checkout.review"
for assignment in 8501 8502; do
    "$bin" assign repository-preview "$state" "$root/$assignment.assignment" > "$assignment.assignment.review"
    "$bin" assign repository-approve "$state" "$root/$assignment.assignment" "$root/$assignment.assignment.review"
    "$bin" poc repository-native "$state" "$assignment" "$root/$assignment.replacement" > "$assignment.publish.log" 2>&1
    execution=$(sed -nE 's/^Repository execution ([0-9]+) published units.py@2.*/\1/p' "$assignment.publish.log")
    [[ $execution =~ ^[1-9][0-9]*$ ]]
    python3 -I - "$assignment" "$execution" <<'PY'
import hashlib, json, sys, time
from pathlib import Path
assignment, execution = map(int, sys.argv[1:])
result = b"2000 grams\n"
Path(f"{assignment}.assembly").write_text(json.dumps({
  "program":"Python check qualification", "nonce":f"{assignment:032x}",
  "expires_at":int(time.time()) + 900, "entry":"check.py", "inputs":[
    {"path":"check.py","cell":"Component","name":"reviewed-check.py","revision":1},
    {"path":"units.py","execution":execution},
  ],
  "python_check":{
    "argv":["2"],"stdin":[],"expected_stdout_bytes":len(result),
    "expected_stdout_sha256":hashlib.sha256(result).hexdigest(),"expected_exit":0,
  },
}))
PY
    "$bin" integrate repository-preview "$state" "$root/$assignment.assembly" > "$assignment.check.review"
    "$bin" integrate repository-approve "$state" "$root/$assignment.assembly" "$root/$assignment.check.review" > "$assignment.approval"
    approval=$(awk '/^Approved Repository Assembly / {gsub(/\./, "", $4); print $4}' "$assignment.approval")
    [[ $approval =~ ^[1-9][0-9]*$ ]]
    result=0
    "$bin" integrate repository-run "$state" "$root/$assignment.assembly" "$approval" > "$assignment.check.log" 2>&1 || result=$?
    grep 'Publication: execution .* already published "units.py"' "$assignment.check.log"
    grep 'guest IPv4 and IPv6 UDP route lookups denied' "$assignment.check.log"
    if [[ $assignment == 8501 ]]; then
        [[ $result == 0 ]]
        grep 'Director-verified transcript pass' "$assignment.check.log"
    else
        [[ $result != 0 ]]
        run=$(sed -nE 's/^area51: Repository Assembly run ([0-9]+) did not match the reviewed Oracle transcript$/\1/p' "$assignment.check.log")
        [[ $run =~ ^[1-9][0-9]*$ ]]
        "$bin" integrate repository-result "$state" "$run" > "$assignment.result.log"
        grep 'Director-verified transcript mismatch' "$assignment.result.log"
        grep 'exit 0 | stderr empty true' "$assignment.result.log"
    fi
done
python3 -I - <<'PY'
import hashlib, json, sqlite3
from pathlib import Path
db = sqlite3.connect(Path("director/disclosures.sqlite3").resolve().as_uri() + "?mode=ro", uri=True)
published = db.execute("""
SELECT assignment, execution, digest FROM executions
JOIN completed_artifacts ON completed_artifacts.execution=executions.id ORDER BY assignment
""").fetchall()
assert len(published) == 2
verdicts = db.execute("""
SELECT r.id, r.scratch, a.review, o.outcome, o.stdout_sha256, o.exit_code, o.stderr_empty
FROM repository_assembly_runs r JOIN repository_assembly_approvals a ON a.id=r.approval
JOIN repository_assembly_oracle_results o ON o.run=r.id ORDER BY r.id
""").fetchall()
assert len(verdicts) == 2
for (assignment, execution, digest), (run, scratch, review, verdict, observed, code, empty) in zip(published, verdicts):
    approved = json.loads(review)
    sources = {item["path"]:item["origin"] for item in approved["inputs"]}
    assert sources["units.py"]["execution"] == execution and sources["units.py"]["sha256"] == digest.hex()
    assert scratch != db.execute("SELECT scratch FROM director_execution_runs WHERE execution=?", (execution,)).fetchone()[0]
    expected, output = ("oracle-pass",b"2000 grams\n") if assignment == 8501 else ("oracle-mismatch",b"2200 grams\n")
    assert verdict == expected and observed == hashlib.sha256(output).digest() and (code, empty) == (0,1)
    print(f"Assignment {assignment}: published {digest.hex()}, independent Assembly {run}: {verdict}")
assert not list(Path("director/worker-runs").iterdir())
PY
