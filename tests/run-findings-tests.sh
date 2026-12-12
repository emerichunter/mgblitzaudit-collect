#!/usr/bin/env bash
# =============================================================================
#  mgblitzaudit — tests/run-findings-tests.sh
#  Vérifie que chaque faiblesse plantée par seed_bad_cluster.js ressort
#  dans le bundle avec le statut attendu (expected.json).
#
#  Usage: bash tests/run-findings-tests.sh BUNDLE_DIR
#  Exit 0 : 0 écart. Exit 1 : au moins un écart.
# =============================================================================
set -uo pipefail

BUNDLE="${1:-}"
EXPECTED="$(dirname "$0")/mongo/expected.json"

if [[ -z "$BUNDLE" ]] || [[ ! -d "$BUNDLE" ]]; then
  echo "Usage: bash run-findings-tests.sh BUNDLE_DIR" >&2
  exit 1
fi

if [[ ! -f "$EXPECTED" ]]; then
  echo "ERREUR: expected.json introuvable à $EXPECTED" >&2
  exit 1
fi

PASS=0; FAIL=0; SKIP=0

_ok()   { PASS=$((PASS+1));  printf "  \033[32mPASS\033[0m  %s\n" "$1"; }
_fail() { FAIL=$((FAIL+1));  printf "  \033[31mFAIL\033[0m  %s\n  \t%s\n" "$1" "${2:-}"; }
_skip() { SKIP=$((SKIP+1));  printf "  \033[90mSKIP\033[0m  %s\n" "$1"; }

echo ""
echo "  mgblitzaudit — test des constats (findings)"
echo "  Bundle  : $BUNDLE"
echo "  Attendu : $EXPECTED"
echo ""

python3 - "$BUNDLE" "$EXPECTED" <<'PY'
import json, os, sys, re

bundle_dir = sys.argv[1]
expected_file = sys.argv[2]

with open(expected_file, encoding="utf-8") as f:
    expected = json.load(f)

controls = expected.get("controls", {})
results = {}

# Charger les fichiers du bundle
def load_bundle_file(pattern):
    """Charge le premier fichier JSON du bundle dont le nom matche pattern."""
    for name in os.listdir(bundle_dir):
        if pattern in name and name.endswith(".json"):
            with open(os.path.join(bundle_dir, name), encoding="utf-8") as f:
                return json.load(f)
    return None

security = load_bundle_file("security_snapshot")
catalog_appdb = load_bundle_file("catalog_db_appdb")
catalog_reporting = load_bundle_file("catalog_db_reporting")
stat_appdb = load_bundle_file("stat_db_appdb")

PASS = 0; FAIL = 0; SKIP = 0

def check(ctrl_name, condition, skip_cond=False, reason=""):
    global PASS, FAIL, SKIP
    ctrl = controls.get(ctrl_name, {})
    expected_status = ctrl.get("expected_status", "FAIL")
    desc = ctrl.get("description", ctrl_name)

    if skip_cond or expected_status == "SKIP":
        print(f"  \033[90mSKIP\033[0m  {ctrl_name}: {desc}")
        SKIP += 1
        return

    if expected_status in ("FAIL", "FAIL_OR_SKIP"):
        if condition:
            print(f"  \033[32mPASS\033[0m  {ctrl_name}: faiblesse détectée comme prévu")
            PASS += 1
        else:
            if expected_status == "FAIL_OR_SKIP":
                print(f"  \033[90mSKIP\033[0m  {ctrl_name}: non détecté (acceptable pour FAIL_OR_SKIP) — {reason}")
                SKIP += 1
            else:
                print(f"  \033[31mFAIL\033[0m  {ctrl_name}: faiblesse NON détectée — {reason or desc}")
                FAIL += 1
    elif expected_status == "PASS":
        if condition:
            print(f"  \033[32mPASS\033[0m  {ctrl_name}: constat positif confirmé")
            PASS += 1
        else:
            print(f"  \033[31mFAIL\033[0m  {ctrl_name}: constat positif attendu mais absent — {reason or desc}")
            FAIL += 1

# --- 1. appdb.events sans validator ---
if catalog_appdb:
    colls = {c["name"]: c for c in catalog_appdb.get("collections", [])}
    events = colls.get("events", {})
    logs = colls.get("logs", {})
    check(
        "schema_no_validator_appdb_events",
        events and not events.get("options", {}).get("_validator_present", True),
        skip_cond=(events is None),
        reason="collection 'events' absente du bundle"
    )
    check(
        "schema_no_validator_appdb_logs",
        logs and not logs.get("options", {}).get("_validator_present", True),
        skip_cond=(logs is None),
        reason="collection 'logs' absente"
    )
    # TTL manquant sur logs
    if logs:
        has_ttl = any(
            idx.get("expireAfterSeconds") is not None
            for idx in logs.get("indexes", [])
        )
        check("index_no_ttl_appdb_logs", not has_ttl, reason="index TTL présent sur logs (inattendu)")
    else:
        check("index_no_ttl_appdb_logs", False, skip_cond=True)
else:
    check("schema_no_validator_appdb_events", False, skip_cond=True, reason="catalog_db_appdb.json absent")
    check("schema_no_validator_appdb_logs", False, skip_cond=True)
    check("index_no_ttl_appdb_logs", False, skip_cond=True)

# --- 2. reporting.metrics sans validator ---
if catalog_reporting:
    colls_r = {c["name"]: c for c in catalog_reporting.get("collections", [])}
    metrics = colls_r.get("metrics", {})
    check(
        "schema_no_validator_reporting_metrics",
        metrics and not metrics.get("options", {}).get("_validator_present", True),
        skip_cond=(metrics is None)
    )
else:
    check("schema_no_validator_reporting_metrics", False, skip_cond=True, reason="catalog_db_reporting.json absent")

# --- 3. User root ---
if security:
    users = security.get("users", [])
    has_root_user = any(
        any(r.get("role") == "root" for r in u.get("roles", []))
        for u in users
        if isinstance(u, dict) and "roles" in u
    )
    check("security_user_root_role", has_root_user, reason="aucun user avec rôle root détecté")

    # SCRAM-SHA-1
    has_weak_scram = any(
        "SCRAM-SHA-1_WEAK" in (u.get("credential_types", {}).get("credential_types", []) if isinstance(u.get("credential_types"), dict) else [])
        for u in users
        if isinstance(u, dict)
    )
    check("security_weak_scram_sha1", has_weak_scram, reason="SCRAM-SHA-1 non détecté (acceptable si MongoDB 6.0+ a refusé)")
else:
    check("security_user_root_role", False, skip_cond=True, reason="security_snapshot.json absent")
    check("security_weak_scram_sha1", False, skip_cond=True)

# --- 4. Zero-knowledge : aucun bloc credentials brut ---
zk_ok = True
secret_ere = re.compile(r'"(storedKey|serverKey)"|"salt"\s*:|"iterationCount"')
for fname in os.listdir(bundle_dir):
    if not fname.endswith(".json"): continue
    with open(os.path.join(bundle_dir, fname), encoding="utf-8", errors="replace") as f:
        content = f.read()
    if secret_ere.search(content):
        print(f"  \033[31mFAIL\033[0m  zero_knowledge_no_credentials_block: secret trouvé dans {fname}")
        zk_ok = False
        FAIL += 1
        break
if zk_ok:
    check("zero_knowledge_no_credentials_block", True)

# --- 5. Profiler désactivé ---
if stat_appdb:
    ps = stat_appdb.get("profiling_status", {})
    profiler_off = isinstance(ps, dict) and ps.get("was") == 0
    check("profiler_disabled", profiler_off, reason="profiler non désactivé ou stat absent")
else:
    check("profiler_disabled", False, skip_cond=True, reason="stat_db_appdb.json absent")

# --- Résumé ---
print("")
print(f"  {PASS} passés, {FAIL} échoués, {SKIP} ignorés")
if FAIL > 0:
    print("  \033[31mRESULT: FAILED\033[0m")
    sys.exit(1)
else:
    print("  \033[32mRESULT: PASSED\033[0m")
    sys.exit(0)
PY
