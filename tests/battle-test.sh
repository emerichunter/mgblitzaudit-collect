#!/usr/bin/env bash
# =============================================================================
#  mgblitzaudit — tests/battle-test.sh
#  Mince appel au vérificateur partagé blitz-common/lib/battle-test.sh
#  Usage : bash tests/battle-test.sh BUNDLE_DIR [OPTIONS]
# =============================================================================
set -uo pipefail

# Racine de blitz-common (surchargeable via BCOMMON_ROOT)
BCOMMON_ROOT="${BCOMMON_ROOT:-/root/work/blitz-common}"

if [[ ! -f "$BCOMMON_ROOT/lib/battle-test.sh" ]]; then
  echo "ERREUR: blitz-common introuvable à $BCOMMON_ROOT" >&2
  echo "  Exporter BCOMMON_ROOT=/chemin/vers/blitz-common" >&2
  exit 1
fi

export BCOMMON_ROOT
exec bash "$BCOMMON_ROOT/lib/battle-test.sh" "$@"
