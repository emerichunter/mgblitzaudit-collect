#!/usr/bin/env bash
# =============================================================================
# tests/mongo/run-findings-tests.sh — wrapper de check_findings.py
# Usage : bash run-findings-tests.sh --bundle DIR [--expected FILE] [--quiet]
#         BUNDLE_DIR=DIR bash run-findings-tests.sh
# =============================================================================
set -euo pipefail

exec python3 "$(dirname "$0")/check_findings.py" "$@"
