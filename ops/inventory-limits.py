#!/usr/bin/env python3
"""Inventory source-declared limits without inspecting state or contacting a provider."""

import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs/LIMIT_INVENTORY.tsv"
RUST = re.compile(
    r"(?m)^\s*(?:pub(?:\([^\n)]*\))?\s+)?const\s+([A-Z][A-Z0-9_]*)\s*:\s*[^=;\n]+?\s*=\s*([^;]{1,500});"
)
NAME = re.compile(
    r"(?:^|_)(?:MAX(?:IMUM)?|MIN(?:IMUM)?|CAP|CEILING|LIMIT|LIMITS|BUDGET|TIMEOUT|DEADLINE|TTL|"
    r"WINDOW|GRACE|TIME|SECONDS|RETRY|RETRIES|ATTEMPTS|CAPACITY|FRAME|FRAMES|CHUNK|BUFFER|BACKOFF|"
    r"BYTES|MIB|KIB|VCPUS|FANOUT|DEPTH|INTERVAL|POLL|COUNT)(?:_|$)"
)
SCRIPT = re.compile(r"^\s*(?:readonly\s+)?([A-Za-z][A-Za-z\d_]*)\s*=\s*(.+)$")
INLINE = re.compile(
    r"(?i)CHECK\s*\([^\n]*(?:\blength\s*\(|\bBETWEEN\b|[<>]=?\s*\d)|"
    r"\b(?:setrlimit|LIMIT\s+\d|sleep\s+\d|timeout\s+\d)\b|"
    r"(?:--max-(?:time|filesize|attempts)|--connect-timeout|timeout-minutes:|ConnectTimeout=)\s*\d|"
    r"(?:(?:from_(?:secs|millis)|read_file|\.take|\.truncate)\s*\()\s*(?:[^,\n()]+,\s*)?\d[\d_]*(?:\s*\*\s*\d[\d_]*)*\s*\)|"
    r"(?:\.len\(\)|\b(?:count|depth|requests|tokens|size|budget)\b)\s*(?:>|<|>=|<=)\s*\d[\d_]*\b"
)


def classify(path, name, value):
    if path == "src/budget_policy.rs" or name in {"MAX_BUDGET_POLICY_BYTES", "MANUAL_POLL"}:
        return "hard", "Repository token extension safety bound; reviewed per-execution budgets stay below it."
    if name == "DEFAULT_CHECKOUT_FILE_BYTES":
        return "soft-default", "Director can set a checkout selection file budget."
    if name in {"MAX_CHECKOUT_FILE_BYTES", "MAX_CHECKOUT_SCAN_BYTES", "MAX_CHECKOUT_REVIEW_BYTES"}:
        return "hard", "Checkout implementation ceiling, separate from the selected budget."
    if name in {"MAX_BUNDLE_FILES", "MAX_BUNDLE_BYTES", "MAX_ARTIFACT_BYTES", "MAX_BRIEF_BYTES"}:
        return "split", "Make the workload budget configurable. Retain a separately enforced protocol or storage ceiling."
    if path.startswith("src/ledger/") and name == "inline":
        if "length" in value and re.search(r"\b(?:16|32|64)\b", value):
            return "hard", "Retain schema integrity constraints. Review mixed expressions before changing them."
        if any(s in path for s in ("source_bundle", "repository", "inference", "capacity", "assembly")):
            return "split", "Retain schema integrity. Where size or usage is also policy, allow setting a smaller reviewed budget."
        return "review", "Distinguish storage integrity from a workload cap before making any field configurable."
    if path.startswith(("fixtures/", "ops/smoke", "ops/test-", "ops/probe-", ".github/")) or "FIXTURE" in name or "TEST" in name:
        return "fixture", "Test, qualification, or CI envelope. Do not expose it as an operational policy knob."
    if any(key in path for key in ("protocol.rs", "capsule.rs", "callback", "artifact_import", "package_release", "source_bundle.rs")):
        return "hard", "Parser, transport, import or canonicalization ceiling. Keep the boundary independent of workload settings."
    if any(key in path for key in ("responses", "signin", "destinations", "relay", "tls", "krun", "conformance", "director_browser", "snapshot")):
        if any(key in name for key in ("REQUESTS", "TOKENS", "COST", "DURATION")):
            return "split", "Allow a reviewed workload budget below an enforced provider or backend ceiling."
        return "hard", "Keep bounds on untrusted I/O, runtime admission or custody. Requalify changes to this ceiling."
    if any(key in name for key in ("TIMEOUT", "ATTEMPTS", "DEADLINE", "RETRY", "VCPUS", "MEMORY", "RSS", "REVIEW_BYTES", "BUDGET")):
        return "soft-candidate", "Consider a reviewed, lower operator-selected value inside an enforced ceiling."
    return "review", "Identify the trust boundary and whether the value is behavior, quota, or representation before converting it."


def compact(s):
    return " ".join(s.split())[:220]


def inventory():
    paths = [*ROOT.glob("src/**/*.rs"), *ROOT.glob("ops/*.sh"), *ROOT.glob("ops/*.py"),
             *ROOT.glob("fixtures/**/*.rs"), *ROOT.glob("fixtures/**/*.sh"),
             *ROOT.glob(".github/workflows/*"), ROOT / "build.sh"]
    rows = []
    for p in sorted(set(paths)):
        path = p.relative_to(ROOT).as_posix()
        data = p.read_text(encoding="utf-8")
        seen = set()
        if p.suffix == ".rs":
            for declaration in RUST.finditer(data):
                name, value = declaration.groups()
                if NAME.search(name):
                    line = data.count("\n", 0, declaration.start(1)) + 1
                    seen.add(line)
                    rows.append((path, line, name, compact(value)))
        for line, code in enumerate(data.splitlines(), 1):
            code = code.strip()
            if line in seen or not code or code.startswith(("//", "#")):
                continue
            declaration = SCRIPT.match(code) if p.suffix in {".py", ".sh"} else None
            if declaration and NAME.search(declaration[1].upper()) and re.search(r"\d", declaration[2]):
                rows.append((path, line, declaration[1], compact(declaration[2])))
            elif INLINE.search(code) and (p.suffix != ".py" or p.name != Path(__file__).name):
                rows.append((path, line, "inline", compact(code)))
    out = ["path\tline\tname\tdefinition\tdisposition\trationale"]
    for path, line, name, value in sorted(set(rows)):
        status, reason = classify(path, name, value)
        out.append(f"{path}\t{line}\t{name}\t{value}\t{status}\t{reason}")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the checked-in inventory is current")
    args = parser.parse_args()
    catalog = inventory()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != catalog:
            parser.exit(1, "Limit inventory changed. Run python3 -I ops/inventory-limits.py.\n")
    else:
        OUTPUT.write_text(catalog, encoding="utf-8")
    print(f"{catalog.count(chr(10)) - 1} limit candidates")
