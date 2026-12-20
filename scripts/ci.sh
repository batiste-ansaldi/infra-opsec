#!/bin/sh
# Unit tests, then the self-audit of the tree and of the whole history.
# Usage: scripts/ci.sh [all|tests|audit]     PYTHON selects the interpreter.
set -eu
cd "$(dirname "$0")/.."
PYTHON=${PYTHON:-python3}

run_tests() {
    "$PYTHON" -m unittest discover -s tests
}

run_audit() {
    "$PYTHON" -m infra_opsec scan .
    "$PYTHON" -m infra_opsec scan . --history
}

case "${1:-all}" in
    all) run_tests; run_audit ;;
    tests) run_tests ;;
    audit) run_audit ;;
    *) echo "usage: scripts/ci.sh [all|tests|audit]" >&2; exit 2 ;;
esac
