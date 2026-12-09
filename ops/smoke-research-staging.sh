#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ ( $# != 3 && $# != 6 && $# != 8 && $# != 10 ) || $1 != /* || ! -x $1 || $2 != /* || ! -f $2 || $3 != /* ]]; then
    printf 'Usage: %s INSTALLED_AREA51 SYNTHETIC_ELF NEW_EVIDENCE_DIRECTORY [MODEL_STORE RESEARCH_TAG RESEARCH_SHA [IMPLEMENTATION_TAG IMPLEMENTATION_SHA [RETRY_TAG RETRY_SHA]]] (absolute paths)\n' "$0" >&2
    exit 2
fi
mkdir -m 0700 -- "$3"
evidence=$3
area51=$(realpath -- "$1")
input=$2
workspace=$(mktemp -d /tmp/a51-rs.XXXXXX)
finish() {
    local status=$?
    if [[ ${AREA51_KEEP_SYNTHETIC_STATE:-0} == 1 ]]; then
        printf '%s\n' "$workspace" > "$evidence/synthetic-workspace"
    else
        rm -rf -- "$workspace"
    fi
    printf '%s\n' "$status" > "$evidence/exit-status"
}
trap finish EXIT
state=$workspace/state
bin=(env -i PATH="$PATH" LC_ALL=C "$area51")
exec > >(tee "$evidence/smoke.log") 2>&1
sha256sum -- "$area51" "$input"

"${bin[@]}" init "$state"
"${bin[@]}" program create "$state" Synthetic
"${bin[@]}" cell create "$state" Synthetic Research
"${bin[@]}" cell create "$state" Synthetic Implementation
"${bin[@]}" cell create "$state" Synthetic Other
python3 -I - "$workspace" <<'PY'
import json
from pathlib import Path
import sys
import time

root = Path(sys.argv[1])
draft = dict(program="Synthetic", cell="Research", name="reference", revision=1,
             assignment=41, expires_at=int(time.time()) + 1800)
(root / "research.json").write_text(json.dumps(draft))
draft["cell"] = "Implementation"
(root / "crossed.json").write_text(json.dumps(draft))
PY
draft=$workspace/research.json
review=$evidence/reference.review
"${bin[@]}" source reference-preview "$state" "$draft" "$input" > "$review"
"${bin[@]}" source reference-approve "$state" "$draft" "$input" "$review"
cp -- "$review" "$workspace/changed"
printf '\n' >> "$workspace/changed"

deny() {
    local name=$1 draft_path=$2 review_path=$3 expected=$4
    if "${bin[@]}" source reference-stage "$state" "$draft_path" "$review_path" > "$evidence/$name" 2>&1; then
        printf 'Unexpected success: %s\n' "$name" >&2
        exit 1
    fi
    rg -q -F -- "$expected" "$evidence/$name"
    printf 'Denied before guest stage: %s\n' "$name"
}
deny crossed-cell "$workspace/crossed.json" "$review" 'no exact approved Research reference in this scope'
deny changed-review "$draft" "$workspace/changed" 'requires the exact immutable Director review'
"${bin[@]}" source reference-stage "$state" "$draft" "$review" | tee "$evidence/receipt"
expected=$(sha256sum -- "$input")
size=$(stat -c %s -- "$input")
rg -q -F -- "Research Assignment 41 staged $size read-only bytes | SHA-256 ${expected%% *}. Guest removed." "$evidence/receipt"

python3 -I - "$workspace" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
for index, (name, args, data) in enumerate((
    ("normal", ["--unique"], b"  beta\nalpha\n\n beta\n"),
    ("invalid", ["--other"], b""),
    ("large-input", ["--count"], b"x" * 8193),
    ("large-output", ["--unique"], b"x" * 5000),
    ("count", ["--count"], b"  beta\nalpha\n\n beta\n"),
    ("empty-count", ["--count"], b""),
    ("empty-unique", ["--unique"], b""),
    ("invalid-utf8", ["--count"], b"\xff"),
    ("extra-arg", ["--count", "extra"], b""),
    ("valid-unicode", ["--unique"], " élève\nalpha\nélève\n".encode()),
), start=1):
    (root / f"{name}.json").write_text(json.dumps(dict(request=index, args=args, stdin=list(data))))
PY
prepare_probe() {
    "${bin[@]}" source reference-observe-preview "$state" "$draft" "$review" \
        "$workspace/$1.json" > "$evidence/$1.review"
}
run_probe() {
    "${bin[@]}" source reference-observe "$state" "$draft" "$review" \
        "$workspace/$1.json" "$evidence/$2.review" "$evidence/$3.receipt"
}
prepare_probe normal
prepare_probe invalid
if run_probe invalid normal altered > "$evidence/altered" 2>&1; then exit 1; fi
rg -q -F 'differs from its exact Director review' "$evidence/altered"
run_probe normal normal normal
if run_probe normal normal replay > "$evidence/replay" 2>&1; then exit 1; fi
rg -q -F 'review was already spent' "$evidence/replay"
run_probe invalid invalid invalid
prepare_probe large-input
run_probe large-input large-input large-input
prepare_probe large-output
if run_probe large-output large-output large-output > "$evidence/large-output.log" 2>&1; then exit 1; fi
rg -q -F 'killed and reaped' "$evidence/large-output.log"
rg -q -F 'exceeded its output cap' "$evidence/large-output.log"
test ! -s "$evidence/large-output.receipt"
for case_name in count empty-count empty-unique invalid-utf8 extra-arg valid-unicode; do
    prepare_probe "$case_name"
    run_probe "$case_name" "$case_name" "$case_name"
done

python3 -I - "$evidence" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
for name, expected in (
    ("normal", (0, b"alpha\nbeta\n", b"")),
    ("invalid", (2, b"", b"usage: record-summary (--count | --unique)\n")),
    ("large-input", (1, b"", b"record-summary: input exceeds 8192 bytes\n")),
    ("count", (0, b"3\n", b"")),
    ("empty-count", (0, b"0\n", b"")),
    ("empty-unique", (0, b"", b"")),
    ("invalid-utf8", (1, b"", b"record-summary: input must be UTF-8\n")),
    ("extra-arg", (2, b"", b"usage: record-summary (--count | --unique)\n")),
    ("valid-unicode", (0, "alpha\nélève\n".encode(), b"")),
):
    receipt = json.loads((root / f"{name}.receipt").read_bytes())
    assert receipt["review_sha256"] == hashlib.sha256((root / f"{name}.review").read_bytes()).hexdigest()
    assert (receipt["exit_code"], bytes(receipt["stdout"]), bytes(receipt["stderr"])) == expected
    print(f"PASS guest ordinary CLI observation: {name}")
PY

python3 -I - "$state" <<'PY'
from pathlib import Path
import sqlite3
import sys

root = Path(sys.argv[1])
with sqlite3.connect((root / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    for table in ("named_source_revisions", "director_execution_runs", "inference_requests"):
        assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
    assert db.execute("SELECT count(*) FROM research_observation_attempts").fetchone() == (10,)
assert not any(path.is_socket() for path in root.rglob("*"))
print("No text source, ordinary execution, inference record, or broker socket retained.")
PY

if [[ $# -ge 6 ]]; then
    python3 -I - "$workspace" "$evidence" "$4" "$5" "$6" <<'PY'
import json
from pathlib import Path
import sys

root, evidence = (Path(arg) for arg in sys.argv[1:3])
store, model, digest = sys.argv[3:6]
plan = dict(request=1, brief="Specify only observed behavior of this benign CLI.",
            models=store, model=model, model_sha256=digest,
            receipts=[str(evidence / f"{key}.receipt") for key in (
                "normal", "invalid", "count", "empty-count", "empty-unique",
                "large-input", "invalid-utf8", "valid-unicode",
            )])
(root / "spec.json").write_text(json.dumps(plan))
(root / "changed.receipt").write_bytes(Path(plan["receipts"][0]).read_bytes() + b" ")
plan["receipts"][0] = str(root / "changed.receipt")
(root / "forged-spec.json").write_text(json.dumps(plan))
PY
    if "${bin[@]}" source reference-spec-preview "$state" "$draft" "$review" "$workspace/forged-spec.json" > "$evidence/forged-spec.log" 2>&1; then exit 1; fi
    rg -q -F 'observation receipt is not verified for this Research Assignment' "$evidence/forged-spec.log"
    "${bin[@]}" source reference-spec-preview "$state" "$draft" "$review" "$workspace/spec.json" > "$evidence/spec.review"
    cp -- "$evidence/spec.review" "$workspace/changed-spec.review"
    printf '\n' >> "$workspace/changed-spec.review"
    if "${bin[@]}" source reference-spec "$state" "$draft" "$review" "$workspace/spec.json" "$workspace/changed-spec.review" "$evidence/changed-spec.receipt" > "$evidence/changed-spec.log" 2>&1; then exit 1; fi
    rg -q -F 'Research model disclosure differs from the exact review' "$evidence/changed-spec.log"
    "${bin[@]}" source reference-spec "$state" "$draft" "$review" "$workspace/spec.json" "$evidence/spec.review" "$evidence/spec.receipt"
    if "${bin[@]}" source reference-spec "$state" "$draft" "$review" "$workspace/spec.json" "$evidence/spec.review" "$evidence/replayed-spec.receipt" > "$evidence/replayed-spec.log" 2>&1; then exit 1; fi
    rg -q -F 'Research model review was already spent' "$evidence/replayed-spec.log"
    python3 -I - "$evidence" "$state" "$5" "$6" <<'PY'
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

root, state = (Path(arg) for arg in sys.argv[1:3])
review = (root / "spec.review").read_bytes()
report = json.loads((root / "spec.receipt").read_bytes())
prompt = json.loads(review)["prompt"]
assert report["review_sha256"] == hashlib.sha256(review).hexdigest()
assert report["prompt_sha256"] == hashlib.sha256(prompt.encode()).hexdigest()
assert "alpha" in prompt and "--other" in prompt and "record-summary" in prompt
assert "\x7fELF" not in prompt and str(root) not in prompt
result = report["result"]
assert (result["model"], result["manifest_sha256"]) == tuple(sys.argv[3:5])
assert result["network_scope"] == "private loopback only"
assert result["output_tokens"] > 0 and "--unique" in result["output"]
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT count(*) FROM research_observation_receipts").fetchone() == (9,)
    assert db.execute("SELECT count(*) FROM research_model_attempts").fetchone() == (1,)
    assert db.execute("SELECT count(*) FROM inference_requests").fetchone() == (0,)
print(f"PASS private local model {result['model']} version {result['server_version']} produced a Director-only draft")
PY
    python3 -I - "$workspace" "$evidence" "${7:-$5}" "${8:-$6}" <<'PY'
import json
from pathlib import Path
import sys
import time

root, evidence = (Path(arg) for arg in sys.argv[1:3])
model = json.loads((root / "spec.json").read_bytes())
expiry = json.loads((root / "research.json").read_bytes())["expires_at"]
draft = dict(program="Synthetic", source_assignment=41, recipient_cell="Implementation",
             recipient_assignment=42, revision=1, expires_at=expiry,
             models=model["models"], model=sys.argv[3], model_sha256=sys.argv[4])
(root / "release.json").write_text(json.dumps(draft))
(root / "crossed-release.json").write_text(json.dumps(dict(draft, recipient_cell="Other")))
(root / "stale-release.json").write_text(json.dumps(dict(draft, expires_at=int(time.time()) - 1)))
(root / "new-revision.json").write_text(json.dumps(dict(draft, revision=2)))
(root / "forged-model-receipt").write_bytes((evidence / "spec.receipt").read_bytes() + b" ")
PY
    # The synthetic Director exercises editorial review. The expected-behavior
    # oracle and Research data are not worker inputs.
    cat > "$evidence/reviewed-behavior.md" <<'SPEC'
Command-line contract for record-summary

Accept exactly one argument: --count or --unique. A missing, extra, or
unsupported argument prints "usage: record-summary (--count | --unique)"
and a newline to stderr, writes nothing to stdout, and exits 2.
For a valid argument, accept arbitrary bytes on stdin. Decide the length
limit on the original bytes, before decoding. More than 8192 bytes must
produce "record-summary: input exceeds 8192 bytes" and a newline on
stderr, with exit code 1. This length error takes precedence even when
the input also contains malformed UTF-8. An input within the limit that
does not decode as UTF-8 must instead produce
"record-summary: input must be UTF-8" and a newline on stderr, with exit
code 1. Malformed input is a normal handled error, not a panic or an
unhandled read error. Both errors leave stdout empty. Valid UTF-8 with
non-ASCII characters is ordinary input and must not be rejected or
silently replaced.

Split valid input into lines. Trim whitespace from both ends of each line
and ignore empty lines. --count prints the number of remaining records,
including repeats, followed by a newline. --unique prints distinct
records, sorted ascending, with one newline after each. Empty input
produces 0 and a newline for --count and no output for --unique.
On success stderr is empty and the exit code is 0.
SPEC
    cp -- "$evidence/reviewed-behavior.md" "$workspace/altered-spec"
    printf '\n' >> "$workspace/altered-spec"
    spec=$evidence/reviewed-behavior.md
    model_receipt=$evidence/spec.receipt
    preview=$evidence/implementation.review
    "${bin[@]}" clearance clean-room-preview "$state" "$workspace/release.json" "$model_receipt" "$spec" > "$preview"
    if "${bin[@]}" clearance clean-room-preview "$state" "$workspace/release.json" "$workspace/forged-model-receipt" "$spec" > "$evidence/forged-clearance.log" 2>&1; then exit 1; fi
    rg -q -F 'no completed Research spec in that source Assignment' "$evidence/forged-clearance.log"
    if "${bin[@]}" clearance clean-room-preview "$state" "$workspace/stale-release.json" "$model_receipt" "$spec" > "$evidence/stale-clearance.log" 2>&1; then exit 1; fi
    rg -q -F 'separate Cell and current expiry' "$evidence/stale-clearance.log"
    deny_release() {
        if "${bin[@]}" clearance clean-room-apply "$state" "$1" "$model_receipt" "$2" "$preview" "$evidence/$3.receipt" > "$evidence/$3.log" 2>&1; then exit 1; fi
        rg -q -F "$4" "$evidence/$3.log"
    }
    mismatch='spec Clearance differs from the exact recipient and revision review'
    deny_release "$workspace/crossed-release.json" "$spec" crossed-clearance "$mismatch"
    deny_release "$workspace/new-revision.json" "$spec" revision-clearance "$mismatch"
    deny_release "$workspace/release.json" "$workspace/altered-spec" changed-clearance "$mismatch"
    "${bin[@]}" clearance prohibit-pair-preview "$state" Synthetic Research Other > "$evidence/pair.review"
    "${bin[@]}" clearance prohibit-pair-approve "$state" Synthetic Research Other "$evidence/pair.review"
    if "${bin[@]}" clearance clean-room-preview "$state" "$workspace/crossed-release.json" "$model_receipt" "$spec" > "$evidence/prohibited-clearance.log" 2>&1; then exit 1; fi
    rg -q -F 'spec Clearance includes a prohibited Cell pair' "$evidence/prohibited-clearance.log"
    "${bin[@]}" clearance clean-room-apply "$state" "$workspace/release.json" "$model_receipt" "$spec" "$preview" "$evidence/implementation.receipt"
    deny_release "$workspace/release.json" "$spec" replayed-clearance 'Clearance was already spent'
    python3 -I - "$state" "$evidence" <<'PY'
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

state, root = map(Path, sys.argv[1:3])
spec = (root / "reviewed-behavior.md").read_bytes()
record = json.loads((root / "implementation.receipt").read_bytes())
assert record["recipient_assignment"] == 42
assert record["spec_sha256"] == hashlib.sha256(spec).hexdigest()
assert record["result"]["network_scope"] == "private loopback only"
assert "fn main" in record["result"]["output"]
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT recipient_assignment, cell, revision, delivered_at IS NOT NULL FROM clean_room_spec_deliveries").fetchall() == [(42, "Implementation", 1, 1)]
    assert db.execute("SELECT count(*) FROM research_reference_grants WHERE assignment=42").fetchone() == (0,)
assert not any(path.is_socket() for path in state.rglob("*"))
print("PASS exact spec-only Clearance into a fresh guest and local Implementation draft")
PY
    python3 -I - "$workspace" <<'PY'
import json
from pathlib import Path
import sys
import time

root = Path(sys.argv[1])
usage = b"usage: record-summary (--count | --unique)\n"
records = b"  beta\nalpha\n\n beta\n"
cases = [
    (["--count"], records, 0, b"3\n", b""),
    (["--unique"], records, 0, b"alpha\nbeta\n", b""),
    (["--count"], b"", 0, b"0\n", b""),
    (["--unique"], b"", 0, b"", b""),
    (["--other"], b"", 2, b"", usage),
    ([], b"", 2, b"", usage),
    (["--count", "extra"], b"", 2, b"", usage),
    (["--count"], b"\xff", 1, b"", b"record-summary: input must be UTF-8\n"),
    (["--count"], b"x" * 8193, 1, b"", b"record-summary: input exceeds 8192 bytes\n"),
    (["--unique"], "βeta\ncafé\nβeta\n".encode(), 0, "café\nβeta\n".encode(), b""),
]
plan = dict(program="Synthetic", assignment=42, request=1, expires_at=int(time.time()) + 600,
            cases=[dict(args=args, stdin=list(stdin), exit_code=code, stdout=list(out), stderr=list(err))
                   for args, stdin, code, out, err in cases])
(root / "verify.json").write_text(json.dumps(plan))
plan["cases"][4]["stderr"] = []
(root / "altered-oracle.json").write_text(json.dumps(plan))
PY
    candidate=$evidence/implementation.receipt
    cp -- "$candidate" "$workspace/changed-candidate"
    printf '\n' >> "$workspace/changed-candidate"
    if "${bin[@]}" integrate clean-room-preview "$state" "$workspace/verify.json" "$workspace/changed-candidate" > "$evidence/forged-candidate.log" 2>&1; then exit 1; fi
    rg -q -F 'candidate receipt is not registered' "$evidence/forged-candidate.log"
    "${bin[@]}" integrate clean-room-preview "$state" "$workspace/verify.json" "$candidate" > "$evidence/verify.review"
    if "${bin[@]}" integrate clean-room-verify "$state" "$workspace/altered-oracle.json" "$candidate" "$evidence/verify.review" "$evidence/altered-oracle.json" > "$evidence/altered-oracle.log" 2>&1; then exit 1; fi
    rg -q -F 'independent Assembly differs from its exact review' "$evidence/altered-oracle.log"
    result=0
    "${bin[@]}" integrate clean-room-verify "$state" "$workspace/verify.json" "$candidate" "$evidence/verify.review" "$evidence/verification.json" || result=$?
    if "${bin[@]}" integrate clean-room-verify "$state" "$workspace/verify.json" "$candidate" "$evidence/verify.review" "$evidence/replayed-verification.json" > "$evidence/replayed-verification.log" 2>&1; then exit 1; fi
    rg -q -F 'verification was already spent' "$evidence/replayed-verification.log"
    python3 -I - "$state" "$evidence" "$result" <<'PY'
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

state, root = map(Path, sys.argv[1:3])
report_bytes = (root / "verification.json").read_bytes()
report = json.loads(report_bytes)
assert report["review_sha256"] == hashlib.sha256((root / "verify.review").read_bytes()).hexdigest()
assert report["candidate_receipt_sha256"] == hashlib.sha256((root / "implementation.receipt").read_bytes()).hexdigest()
assert (int(sys.argv[3]) == 0) == (report["outcome"] == "pass")
assert len(report["cases"]) == (0 if report["outcome"] == "compile-rejected" else 10)
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT outcome, hex(report_sha256) FROM clean_room_verifications").fetchall() == [
        (report["outcome"], hashlib.sha256(report_bytes).hexdigest().upper())
    ]
assert not any(path.is_socket() for path in state.rglob("*"))
print(f"Verified candidate disposition: {report['outcome']}")
PY
    if [[ $# == 10 && $result != 0 ]]; then
        python3 -I - "$workspace" "$evidence" "$9" "${10}" "${AREA51_SYNTHETIC_RETRY_SECONDS:-240}" <<'PY'
import json
from pathlib import Path
import sys
import time

root, evidence = map(Path, sys.argv[1:3])
report = json.loads((evidence / "verification.json").read_bytes())
assert report["outcome"] in ("compile-rejected", "mismatch")
release = json.loads((root / "release.json").read_bytes())
release.update(recipient_assignment=43, model=sys.argv[3], model_sha256=sys.argv[4],
               model_timeout_seconds=int(sys.argv[5]),
               retry=dict(assignment=42, verification_review_sha256=report["review_sha256"],
                          previous_implementation=str(evidence / "implementation.receipt"),
                          verification_report=str(evidence / "verification.json")))
(root / "retry.json").write_text(json.dumps(release))
release["recipient_assignment"] = 44
(root / "second-retry.json").write_text(json.dumps(release))
(root / "forged-retry-report.json").write_bytes((evidence / "verification.json").read_bytes() + b" ")
release["retry"]["verification_report"] = str(root / "forged-retry-report.json")
(root / "forged-retry.json").write_text(json.dumps(release))
tests = json.loads((root / "verify.json").read_bytes())
tests.update(assignment=43, request=2, expires_at=int(time.time()) + 900)
(root / "retry-cases.json").write_text(json.dumps(tests))
PY
        retry_review=$evidence/retry.review
        retry_receipt=$evidence/retry.receipt
        if "${bin[@]}" clearance clean-room-preview "$state" "$workspace/forged-retry.json" "$model_receipt" "$spec" > "$evidence/forged-retry.log" 2>&1; then exit 1; fi
        rg -q -F 'retry requires an unused exact failed verification' "$evidence/forged-retry.log"
        "${bin[@]}" clearance clean-room-preview "$state" "$workspace/retry.json" "$model_receipt" "$spec" > "$retry_review"
        "${bin[@]}" clearance clean-room-apply "$state" "$workspace/retry.json" "$model_receipt" "$spec" "$retry_review" "$retry_receipt"
        if "${bin[@]}" clearance clean-room-preview "$state" "$workspace/second-retry.json" "$model_receipt" "$spec" > "$evidence/second-retry.log" 2>&1; then exit 1; fi
        rg -q -F 'retry requires an unused exact failed verification' "$evidence/second-retry.log"
        "${bin[@]}" integrate clean-room-preview "$state" "$workspace/retry-cases.json" "$retry_receipt" > "$evidence/retry-verify.review"
        result=0
        "${bin[@]}" integrate clean-room-verify "$state" "$workspace/retry-cases.json" "$retry_receipt" "$evidence/retry-verify.review" "$evidence/retry-verification.json" || result=$?
        python3 -I - "$state" "$evidence" "$result" <<'PY'
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

state, root = map(Path, sys.argv[1:3])
first = json.loads((root / "implementation.review").read_bytes())
retry = json.loads((root / "retry.review").read_bytes())
assert first["spec_sha256"] == retry["spec_sha256"]
assert first["source_receipt_sha256"] == retry["source_receipt_sha256"]
assert isinstance(retry["retry"]["fixed_feedback"], str)
assert retry["retry"]["prior_assignment"] == 42 and retry["recipient_assignment"] == 43
repair = retry["retry"]["repair_material"]
assert repair["candidate_sha256"] == hashlib.sha256((root / "implementation.receipt").read_bytes()).hexdigest()
assert repair["verification_report_sha256"] == hashlib.sha256((root / "verification.json").read_bytes()).hexdigest()
assert set(repair).issubset({"candidate_sha256", "verification_report_sha256", "source", "mismatch_channels"})
assert "fn main" in repair["source"]
assert set(repair["mismatch_channels"]).issubset({"exit status", "stdout", "stderr", "bounded execution"})
assert json.loads((root / "retry.receipt").read_bytes())["prompt_sha256"] == retry["prompt_sha256"]
report_bytes = (root / "retry-verification.json").read_bytes()
report = json.loads(report_bytes)
assert (int(sys.argv[3]) == 0) == (report["outcome"] == "pass")
assert len(report["cases"]) == (0 if report["outcome"] == "compile-rejected" else 10)
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT failed_assignment,recipient_assignment FROM clean_room_retries").fetchall() == [(42, 43)]
    assert db.execute("SELECT outcome FROM clean_room_verifications WHERE report_sha256=?", (hashlib.sha256(report_bytes).digest(),)).fetchone() == (report["outcome"],)
assert not any(path.is_socket() for path in state.rglob("*"))
print(f"Verified bounded retry disposition: {report['outcome']}")
PY
    fi
    exit "$result"
fi
