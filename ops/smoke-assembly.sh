#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
compile=false
contractor=false
while [[ ${1:-} == --* ]]; do
    case "$1" in
        --compile) compile=true ;;
        --with-contractor) contractor=true; compile=true ;;
        *) printf 'Unknown smoke option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done
bundle=${1:-"$repo/target/area51-bundle"}
area51="$bundle/area51"
worker="$bundle/area51-worker"
state=$(mktemp -d /tmp/a51-assembly.XXXXXX)
trap 'rm -rf -- "$state"' EXIT

reject() {
    local expected=$1
    shift
    local output
    if output=$("$@" 2>&1) || [[ $output != *"$expected"* ]]; then
        printf 'Unexpected command result\n%s\n' "$output" >&2
        return 1
    fi
    printf 'Verified rejection of %s\n' "$expected"
}

program='Synthetic status monitor'
"$area51" init "$state"
"$area51" program create "$state" "$program"
for cell in Clamp Invert Severity; do
    "$area51" cell create "$state" "$program" "$cell"
done
"$area51" program list "$state" > "$state/organization-before"
printf 'Program %s\n  Cell Clamp\n  Cell Invert\n  Cell Severity\n' "$program" > "$state/expected-before"
diff -u "$state/expected-before" "$state/organization-before"
"$area51" poc preview > "$state/capsules"
sed 's/Cell Clamp | Assignment 101/Cell Invert | Assignment 101/' "$state/capsules" > "$state/changed-cells"
reject "reviewed preview differs" "$area51" poc approve "$state" "$state/changed-cells"
"$area51" poc approve "$state" "$state/capsules"
"$area51" program list "$state" > "$state/organization"
"$area51" poc organization "$state" > "$state/legacy-organization"
cmp "$state/organization" "$state/legacy-organization"
cat > "$state/expected-organization" <<'EOF'
Program Synthetic status monitor
  Cell Clamp
    Assignment 101
  Cell Invert
    Assignment 102
    Assignment 103
  Cell Severity
    Assignment 104
    Assignment 105
EOF
diff -u "$state/expected-organization" "$state/organization"
"$area51" poc release-preview > "$state/release"
sed 's/through 100 inclusive/through 101 inclusive/' "$state/release" > "$state/changed-release"
reject "reviewed Clearance differs" "$area51" poc release-approve "$state" "$state/changed-release"
"$area51" poc release-approve "$state" "$state/release"
"$area51" poc release-preview severity > "$state/alternate-release"
"$area51" poc release-approve "$state" "$state/alternate-release" severity
"$area51" poc run "$bundle/runtime" "$worker" --ledger "$state"
"$area51" poc archive-disclosures "$state" > "$state/archive-disclosures"
test "$(grep -c '^Archive disclosure ' "$state/archive-disclosures")" = 4
test "$(grep -c '^Archive disclosure [1-4] | execution 2 | metadata | acknowledged$' "$state/archive-disclosures")" = 2
test "$(grep -c '^Archive disclosure [1-4] | execution 2 | markdown | acknowledged$' "$state/archive-disclosures")" = 2
test "$(grep -Fxc '  Revision 1@1' "$state/archive-disclosures")" = 4
test "$(grep -Fxc '  Exact payload "1@1 | Invert contract\n"' "$state/archive-disclosures")" = 2
"$area51" poc archive "$state" > "$state/archive"
grep -Fx 'Archive 1@1 | Invert contract | Director only false' "$state/archive"
grep -Fx 'Archive 2@2 | Director contract update 2 | Director only true' "$state/archive"
grep -Fx 'Proposal 1 | page 3@1 | execution 2 | pending' "$state/archive"
"$area51" poc archive-review "$state" 1 > "$state/proposal"
grep -Fx 'Requires Program Synthetic status monitor | Cell Clamp' "$state/proposal"
grep -Fx 'Requires Program Synthetic status monitor | Cell Invert' "$state/proposal"
sed 's/input flag is false/input flag is true/' "$state/proposal" > "$state/changed-proposal"
reject "reviewed Archive proposal differs" "$area51" poc archive-accept "$state" 1 "$state/changed-proposal"
"$area51" poc archive-accept "$state" 1 "$state/proposal"
reject "Archive proposal was already accepted" "$area51" poc archive-accept "$state" 1 "$state/proposal"
"$area51" poc archive "$state" > "$state/archive"
grep -Fx 'Archive 3@2 | Boolean API notes | Director only false' "$state/archive"
grep -Fx '  Requires Program Synthetic status monitor | Cell Clamp' "$state/archive"
grep -Fx '  Requires Program Synthetic status monitor | Cell Invert' "$state/archive"
grep -Fx 'Proposal 1 | page 3@1 | execution 2 | accepted as revision 2' "$state/archive"
"$area51" poc releases "$state" > "$state/releases"
grep -Fx 'Release 1 | source execution 1 | recipient execution 2 | acknowledged' "$state/releases"
"$area51" poc disclosures "$state" > "$state/disclosures"
grep -Fx '  Commission parent execution 3' "$state/disclosures"
test "$(grep -Fxc '  Execution revoked' "$state/disclosures")" = 2
missing="exact assembly manifest has no Director approval"
reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 1 2
reject "no completed artifact for execution 5" "$area51" poc assembly-preview "$state" 5

"$area51" poc assembly-preview "$state" 1 > "$state/manifest"
cp "$state/manifest" "$state/changed"
printf 'changed\n' >> "$state/changed"
reject "reviewed manifest differs" "$area51" poc assembly-approve "$state" "$state/changed" 1
"$area51" poc assembly-approve "$state" "$state/manifest" 1
"$area51" poc assembly-stage "$state" "$bundle/runtime" "$worker" 1
reject "Assembly run 2 failed" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 1
reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 1 2

"$area51" poc assembly-preview "$state" 1 2 > "$state/manifest"
"$area51" poc assembly-approve "$state" "$state/manifest" 1 2
reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 2 1
"$area51" poc assembly-stage "$state" "$bundle/runtime" "$worker" 1 2

reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 1 2 3
"$area51" poc assembly-preview "$state" 1 2 3 > "$state/manifest"
grep -Eq '^Slot 0 \| execution 1 \| assignment 101 \| clamp\.rs rev 4 \|' "$state/manifest"
grep -Eq '^Slot 1 \| execution 2 \| assignment 102 \| invert\.rs rev 9 \|' "$state/manifest"
grep -Eq '^Slot 2 \| execution 3 \| assignment 104 \| severity\.rs rev 1 \|' "$state/manifest"
grep -Fx '  Slot 1 requires Program Synthetic status monitor | Cell Clamp' "$state/manifest"
grep -Fx '  Slot 1 requires Program Synthetic status monitor | Cell Invert' "$state/manifest"
for cell in Clamp Invert Severity; do
    grep -Fx "Assembly requires Program Synthetic status monitor | Cell $cell" "$state/manifest"
done
sed '/^Assembly requires Program Synthetic status monitor | Cell Severity$/d' "$state/manifest" > "$state/omitted-cell"
reject "reviewed manifest differs" "$area51" poc assembly-approve "$state" "$state/omitted-cell" 1 2 3
reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 1 2 3
"$area51" poc assembly-approve "$state" "$state/manifest" 1 2 3
reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" 1 3 2
"$area51" poc assembly-stage "$state" "$bundle/runtime" "$worker" 1 2 3

if "$compile"; then
    reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" --compile 1 2 3
    "$area51" poc assembly-preview "$state" --compile 1 2 3 > "$state/compile-manifest"
    "$area51" poc assembly-approve "$state" "$state/compile-manifest" --compile 1 2 3
    "$area51" poc assembly-stage "$state" "$bundle/runtime" "$worker" --compile 1 2 3
fi

"$area51" poc assemblies "$state" > "$state/assembly-runs"
test "$(grep -c '^Assembly [0-9][0-9]* | stage | staged$' "$state/assembly-runs")" = 3
grep -Fx 'Assembly 2 | stage | failed' "$state/assembly-runs"
if "$compile"; then
    test "$(grep -c '^Assembly [0-9][0-9]* |' "$state/assembly-runs")" = 5
    grep -Fx 'Assembly 5 | compile | compiled and tested' "$state/assembly-runs"
else
    test "$(grep -c '^Assembly [0-9][0-9]* |' "$state/assembly-runs")" = 4
fi
grep -Fx 'Assembly requires Program Synthetic status monitor | Cell Severity' "$state/assembly-runs"

# A replacement receives the original grants, even with the accepted revision present.
"$area51" poc run "$bundle/runtime" "$worker" --ledger "$state"
"$area51" poc archive-disclosures "$state" > "$state/archive-disclosures"
test "$(grep -c '^Archive disclosure ' "$state/archive-disclosures")" = 8
test "$(grep -c '^Archive disclosure [5-8] | execution 7 | .* | acknowledged$' "$state/archive-disclosures")" = 4
test "$(grep -Fxc '  Revision 1@1' "$state/archive-disclosures")" = 8
"$area51" poc archive-review "$state" 2 > "$state/stale-proposal"
reject "Archive proposal base revision is stale" "$area51" poc archive-accept "$state" 2 "$state/stale-proposal"

"$area51" poc checkpoint-capture "$state" "$bundle/runtime" "$worker"
"$area51" poc checkpoint-preview "$state" 11 > "$state/checkpoint"
cp "$state/checkpoint" "$state/changed-checkpoint"
printf 'changed\n' >> "$state/changed-checkpoint"
checkpoint_denial="checkpoint has no current unused Director approval"
reject "$checkpoint_denial" "$area51" poc checkpoint-resume "$state" "$state/no-runtime" "$worker" 11
reject "reviewed checkpoint differs" "$area51" poc checkpoint-approve "$state" 11 "$state/changed-checkpoint"
"$area51" poc checkpoint-approve "$state" 11 "$state/checkpoint"
"$area51" poc checkpoint-resume "$state" "$bundle/runtime" "$worker" 11
reject "$checkpoint_denial" "$area51" poc checkpoint-resume "$state" "$state/no-runtime" "$worker" 11
"$area51" poc checkpoints "$state" > "$state/checkpoints"
grep -Fx 'Checkpoint 11 | replacement execution 12 | restored and completed' "$state/checkpoints"
"$area51" poc exposure-probe "$state" "$bundle/runtime" "$worker"
"$area51" poc releases "$state" > "$state/releases"
grep -Fx 'Release 3 | source execution 13 | recipient execution 14 | denied by lineage 102 exposure limit (3/2 Cells)' "$state/releases"
"$area51" poc responses "$bundle/runtime" "$worker"
"$area51" poc signin
"$area51" poc model-catalog > "$state/model-catalog-checks"
cat "$state/model-catalog-checks"
grep -Fx 'Model catalog passed same-subject workspace registration, crossed reauthorization and policy denial checks.' "$state/model-catalog-checks"

if "$contractor"; then
    # The earlier scenarios use fixed fixture execution IDs. Run this after them.
    "$area51" poc contractor-artifact-preview > "$state/contractor-review"
    "$area51" poc contractor-artifact-approve "$state" "$state/contractor-review"
    "$area51" poc contractor-artifact "$state" "$bundle/runtime" "$worker"
    "$area51" poc artifacts "$state" > "$state/artifacts"
    contractor_execution=$(awk '/^Execution [0-9]+ \| assignment 107 \| clamp\.rs rev 5 \|/ {print $2}' "$state/artifacts")
    [[ $contractor_execution =~ ^[1-9][0-9]*$ ]]

    mixed=("$contractor_execution" 2 3)
    "$area51" poc assembly-preview "$state" --compile "${mixed[@]}" > "$state/mixed-manifest"
    for slot in 1 2; do
        grep -F "Slot $slot " "$state/compile-manifest" > "$state/native-slot"
        grep -F "Slot $slot " "$state/mixed-manifest" > "$state/mixed-slot"
        diff -u "$state/native-slot" "$state/mixed-slot"
    done
    grep -E "^Slot 0 \| execution $contractor_execution \| assignment 107 \| clamp\.rs rev 5 \| [0-9]+ bytes \| sha256 [0-9a-f]{64}$" "$state/mixed-manifest"
    test "$(awk '/^Slot 0 / {print $NF}' "$state/compile-manifest")" != \
        "$(awk '/^Slot 0 / {print $NF}' "$state/mixed-manifest")"
    for cell in Clamp Invert Severity; do
        grep -Fx "Assembly requires Program Synthetic status monitor | Cell $cell" "$state/mixed-manifest"
    done

    reject "reviewed manifest differs" "$area51" poc assembly-approve "$state" "$state/compile-manifest" --compile "${mixed[@]}"
    reject "$missing" "$area51" poc assembly-stage "$state" "$state/no-runtime" "$worker" --compile "${mixed[@]}"
    "$area51" poc assemblies "$state" > "$state/after-denial"
    diff -u "$state/assembly-runs" "$state/after-denial"

    "$area51" poc assembly-approve "$state" "$state/mixed-manifest" --compile "${mixed[@]}"
    "$area51" poc assembly-stage "$state" "$bundle/runtime" "$worker" --compile "${mixed[@]}"
    "$area51" poc assemblies "$state" > "$state/mixed-runs"
    awk '/^Assembly 6 \| compile \| compiled and tested$/ {found=1; next} found {print} END {if (!found) exit 1}' \
        "$state/mixed-runs" > "$state/reopened-mixed-manifest"
    diff -u "$state/mixed-manifest" "$state/reopened-mixed-manifest"
    printf 'Verified the mixed-runtime manifest and compile result after reopening the ledger.\n'
fi

"$area51" log "$state" > "$state/operations"
grep -E '"id":"commission:[0-9]+:issued".*"related_execution":[0-9]+' "$state/operations" > "$state/operations-commissions"
test -s "$state/operations-commissions"
grep -F '"id":"assembly:2:failed"' "$state/operations"
grep -F '"id":"assembly:1:succeeded"' "$state/operations"
grep -F '"id":"checkpoint:11:restored"' "$state/operations"
grep -E '"id":"archive-disclosure:[0-9]+:acknowledged"' "$state/operations" > "$state/operations-archive"
test "$(wc -l < "$state/operations-archive")" -eq 8
grep -F '"id":"clearance:1:acknowledged"' "$state/operations"
grep -F '"id":"clearance:3:exposure-denied"' "$state/operations"
grep -F '"id":"archive-proposal:1:accepted"' "$state/operations"
if "$contractor"; then
    grep -F '"id":"assembly:6:succeeded"' "$state/operations"
fi
"$area51" log "$state" --execution 2 > "$state/operations-execution"
grep -F '"id":"artifact:2:published"' "$state/operations-execution"
if grep -vF '"execution":2,' "$state/operations-execution"; then exit 1; fi
printf 'Director Operations Log passed snapshot, exact execution and lifecycle checks.\n'
