#!/usr/bin/env bash
# Synthetic Functional MVP qualification, never protected activation.
set -euo pipefail
exec python3 -I "$(dirname -- "${BASH_SOURCE[0]}")/functional-mvp.py" "$@"
