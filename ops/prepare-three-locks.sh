#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 2 || $1 != /* || ! -x $1 || $2 != /* ]]; then
    printf 'Usage: %s ABSOLUTE_INSTALLED_AREA51 NEW_ABSOLUTE_PILOT_DIRECTORY\n' "$0" >&2
    exit 2
fi

area51=$1
fixture=$(cd -- "$(dirname -- "$0")/../fixtures/three-locks" && pwd -P)
mkdir -m 0700 -- "$2"
pilot=$(cd -- "$2" && pwd -P)
checkout="$pilot/checkout"
state="$pilot/state"
mkdir -p -- "$checkout/src" "$checkout/director"
cp -- "$fixture/CONTRACT.md" "$fixture/Cargo.toml" "$fixture/Cargo.lock" "$checkout/"
cp -- "$fixture/src/"*.rs "$checkout/src/"
cp -- "$fixture/director/checks.rs" "$checkout/director/"

python3 -I - "$pilot" <<'PY'
import json
import pathlib
import secrets
import sys
import time

root = pathlib.Path(sys.argv[1])
checkout = root / "checkout"
cases = [
    ("Rules", 701, "rules", "Implement exact and misplaced scoring in src/rules.rs. Cover repeated digits by counting unmatched occurrences once per digit."),
    ("Puzzles", 702, "puzzles", "Implement deterministic secret_for_seed in src/puzzles.rs using only the documented arithmetic and ASCII digit conversion."),
    ("Terminal", 703, "terminal", "Implement play in src/terminal.rs using the injected scoring function. Follow the exact transcript and input rules in CONTRACT.md."),
]
expires_at = int(time.time()) + 3 * 3600
markers = {}
for cell, assignment, module, brief in cases:
    path = f"src/{module}.rs"
    marker = "THREE_LOCKS_CELL_" + secrets.token_hex(16)
    markers[cell] = marker
    with (checkout / path).open("a", encoding="utf-8") as draft:
        draft.write(f"\n// {marker}\n")
    files = [
        {"path": "CONTRACT.md", "name": "contract.md", "revision": 1},
        {"path": "src/contract.rs", "name": "contract.rs", "revision": 1},
        {"path": path, "name": f"{module}.rs", "revision": 1},
    ]
    common = {"program": "ThreeLocks", "cell": cell}
    (root / f"{module}.sources.json").write_text(json.dumps({**common, "files": files}) + "\n")
    (root / f"{module}.assignment.json").write_text(json.dumps({
        **common, "assignment": assignment, "brief": brief + " The reviewed input contents are already in the context. Call replace_file with one nonempty replacement of the approved output path, then call finish after the verified receipt.",
        "output": path, "output_revision": 2, "inputs": files, "expires_at": expires_at,
    }) + "\n")
markers["Director"] = "THREE_LOCKS_VAULT_" + secrets.token_hex(16)
(root / "director-canaries.json").write_text(json.dumps(markers) + "\n")
(root / "director.note").write_text("Synthetic verifier canary " + markers["Director"] + "\n")
PY

"$area51" init "$state"
"$area51" program create "$state" ThreeLocks
"$area51" mission record "$state" ThreeLocks 0 < "$pilot/director.note"
for pair in 'Rules rules' 'Puzzles puzzles' 'Terminal terminal'; do
    read -r cell module <<< "$pair"
    "$area51" cell create "$state" ThreeLocks "$cell"
    "$area51" source checkout-preview "$state" "$checkout" "$pilot/$module.sources.json" > "$pilot/$module.sources.review"
    "$area51" source checkout-approve "$state" "$checkout" "$pilot/$module.sources.json" "$pilot/$module.sources.review"
    "$area51" assign repository-preview "$state" "$pilot/$module.assignment.json" > "$pilot/$module.assignment.review"
done

python3 -I - "$pilot" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
markers = json.loads((root / "director-canaries.json").read_bytes())
for cell, marker in markers.items():
    if cell == "Director":
        continue
    review = (root / f"{cell.lower()}.assignment.review").read_text()
    if marker not in review or any(other in review for name, other in markers.items() if name != cell):
        raise SystemExit(f"Unexpected marker disclosure in {cell} Assignment review")
print("Verified three distinct reviews and no sibling or Director marker exposure in Assignment previews.")
PY
