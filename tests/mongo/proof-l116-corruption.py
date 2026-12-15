#!/usr/bin/env python3
"""Preuve de bascule L11.6 — harnais ET moteur.

Principe (AGENTS.md R5) : on part d'un bundle seedé et on corrompt
volontairement la section d'un contrôle pour le voir basculer en PASS (finding
confirmé). Un contrôle jamais vu échouer est une décoration.

Couverture : six contrôles L11.6.
  * SHARD-M05 — orphelins / range deletions en attente (rangeDeletions pending)
  * SHARD-M06 — Time Series shardée sur le timeField (déprécié 8.0)
  * PERF-M12  — fragmentation WiredTiger (freeStorageSize/storageSize)
  * PERF-M13  — index multikey sur tableau non borné (>= 100 éléments)
  * STAB-M06  — TTL inopérant (ttlMonitorEnabled=false ou champ non-Date)
  * STAB-M07  — validateur de schéma manquant ou incohérent

Le script écrit les bundles corrompus dans un répertoire de travail et
appelle, pour chacun, le vérificateur du collecteur (check_findings.py) ET le
moteur (mg_report.py --json). Les deux doivent rendre le même PASS.

Une preuve SHARD-M05/M06 exige un bundle shardé (sharding_snapshot présent).
Si le bundle fourni est un replica set, ces deux contrôles sont hors périmètre :
le script le signale et ne les compte pas comme échec.

Usage :
    python3 tests/mongo/proof-l116-corruption.py --bundle /tmp/mg_l11_6_sh \
        [--workdir /tmp/mg_l116_corrupt]
    BUNDLE_DIR=/tmp/mg_l11_6_sh python3 tests/mongo/proof-l116-corruption.py

Exit 0 si toutes les bascules applicables sont prouvées et harnais == moteur.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

COLLECT_DIR = Path(__file__).resolve().parents[2]
CHECK_FINDINGS = COLLECT_DIR / "tests" / "mongo" / "check_findings.py"
MG_REPORT = Path("/root/work/mgblitz/engine/mg_report.py")


def load_json(path):
    with open(path, encoding="utf-8-sig") as handle:
        return json.load(handle)


def dump_json(path, data):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def refresh_integrity(bundle):
    """Recalcule SHA256SUMS puis réécrit manifest.json (comme le collecteur)."""
    names = sorted(
        p.name for p in Path(bundle).iterdir()
        if p.is_file() and p.name not in ("manifest.json", "SHA256SUMS")
    )
    lines = []
    for name in names:
        digest = hashlib.sha256((Path(bundle) / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  ./{name}")
    (Path(bundle) / "SHA256SUMS").write_text("\n".join(lines) + "\n")

    manifest_path = Path(bundle) / "manifest.json"
    manifest = load_json(manifest_path)
    files = []
    for name in names:
        p = Path(bundle) / name
        files.append({
            "name": name,
            "size_bytes": p.stat().st_size,
            "modified": manifest.get("generated_at") or "",
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        })
    manifest["files"] = files
    dump_json(manifest_path, manifest)


def catalog_files(bundle):
    return sorted(Path(bundle).glob("catalog_db_*.json"))


def first_catalog(bundle):
    files = catalog_files(bundle)
    if not files:
        raise RuntimeError("aucun catalog_db_*.json dans le bundle")
    return files[0]


def first_collection(bundle, predicate=None):
    """Renvoie (chemin, index) d'une collection d'un des catalogues du bundle."""
    for path in catalog_files(bundle):
        data = load_json(path)
        for idx, coll in enumerate(data.get("collections", [])):
            if isinstance(coll, dict) and (predicate is None or predicate(coll)):
                return path, idx
    raise RuntimeError("aucune collection correspondante dans les catalogues")


def make_base(source, workdir, name):
    dest = Path(workdir) / name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    return dest


def harnais_status(bundle, check_id, expected):
    proc = subprocess.run(
        [sys.executable, str(CHECK_FINDINGS), "--bundle", str(bundle),
         "--expected", str(expected)],
        capture_output=True, text=True,
    )
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS", "FAIL", "SKIP") and parts[1] == check_id:
            return {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "NA"}[parts[0]]
    return "?"


def moteur_status(bundle, check_id):
    proc = subprocess.run(
        [sys.executable, str(MG_REPORT), "--bundle", str(bundle), "--json"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return "ERR"
    report = json.loads(proc.stdout)
    for finding in report.get("findings", []):
        if finding.get("id") == check_id:
            return finding.get("status")
    return "?"


def bundle_is_sharded(bundle):
    path = Path(bundle) / "sharding_snapshot.json"
    if not path.exists():
        return False
    data = load_json(path)
    return isinstance(data, dict) and data.get("_present") is True


# --- Corruptions -----------------------------------------------------------

def corrupt_range_deletions(bundle):
    """SHARD-M05 : une range deletion en attente."""
    path = Path(bundle) / "sharding_snapshot.json"
    data = load_json(path)
    data["range_deletions"] = {
        "total": 3,
        "pending": 2,
        "by_namespace": {"blitz_sharded_test.mg_shard_range": 2},
        "samples": [
            {"n": "blitz_sharded_test.mg_shard_range", "shard": "rs1",
             "pending": True, "age_ms": 120000},
        ],
        "_note": "corruption de test",
    }
    dump_json(path, data)
    refresh_integrity(bundle)


def corrupt_timeseries_sharded(bundle):
    """SHARD-M06 : collection Time Series shardée sur le timeField."""
    path = Path(bundle) / "sharding_snapshot.json"
    data = load_json(path)
    data["timeseries_sharded"] = [
        {"namespace": "blitz_sharded_ts.system.buckets.ts_sharded",
         "timeField": "ts", "shard_key_fields": ["meta", "control.min.ts"]},
    ]
    dump_json(path, data)
    refresh_integrity(bundle)


def corrupt_fragmentation(bundle):
    """PERF-M12 : fragmentation freeStorageSize/storageSize >= 20 %."""
    path, idx = first_collection(
        bundle, lambda c: not (c.get("name") or "").startswith("system."))
    data = load_json(path)
    coll = data["collections"][idx]
    coll["fragmentation"] = {
        "free_storage_size": 4_000_000,
        "storage_size": 10_000_000,
        "free_ratio": 0.40,
    }
    dump_json(path, data)
    refresh_integrity(bundle)


def corrupt_multikey(bundle):
    """PERF-M13 : index multikey sur tableau non borné (150 éléments)."""
    path, idx = first_collection(bundle, lambda c: not (c.get("name") or "").startswith("system."))
    data = load_json(path)
    coll = data["collections"][idx]
    coll["multikey_sample"] = {
        "sampled": True,
        "fields": [{"field": "tags", "type": "array", "array_len": 150}],
        "unbounded": [{"field": "tags", "array_len": 150}],
    }
    dump_json(path, data)
    refresh_integrity(bundle)


def corrupt_ttl(bundle):
    """STAB-M06 : index TTL sur champ non-Date + moniteur TTL coupé."""
    # Index TTL sur un champ string, et ttl_monitor_enabled=false.
    path = first_catalog(bundle)
    data = load_json(path)
    target = None
    for coll in data.get("collections", []):
        if not isinstance(coll, dict):
            continue
        # Forcer l'échantillon de type pour exposer un champ TTL non-Date.
        coll["multikey_sample"] = {
            "sampled": True,
            "fields": [{"field": "not_a_date", "type": "string", "array_len": None}],
            "unbounded": [],
        }
        coll.setdefault("indexes", [])
        coll["indexes"].append({
            "name": "ix_corrupt_ttl_bad",
            "key": {"not_a_date": 1},
            "expireAfterSeconds": 31536000,
        })
        target = coll
        break
    if target is None:
        raise RuntimeError("aucune collection à corrompre pour le TTL")
    dump_json(path, data)
    # Couper le moniteur sur les nœuds.
    for node in sorted(Path(bundle).glob("node_*.json")):
        nd = load_json(node)
        nd["ttl_monitor_enabled"] = False
        dump_json(node, nd)
    refresh_integrity(bundle)


def corrupt_validator(bundle):
    """STAB-M07 : collection utilisateur sans valideur."""
    path, idx = first_collection(bundle, lambda c: not (c.get("name") or "").startswith("system."))
    data = load_json(path)
    coll = data["collections"][idx]
    opts = coll.setdefault("options", {})
    opts["_validator_present"] = False
    opts["validationLevel"] = None
    opts["validationAction"] = None
    # Forcer la présence du marqueur L11.6 (déjà vrai sur un bundle 8.0 seedé).
    coll.setdefault("multikey_sample", {"sampled": True, "fields": [], "unbounded": []})
    dump_json(path, data)
    refresh_integrity(bundle)


CORRUPTIONS = (
    ("SHARD-M05", corrupt_range_deletions, "sharded", "range deletion pending injectée"),
    ("SHARD-M06", corrupt_timeseries_sharded, "sharded", "Time Series shardée sur timeField"),
    ("PERF-M12", corrupt_fragmentation, "any", "freeStorageSize/storageSize = 40 %"),
    ("PERF-M13", corrupt_multikey, "any", "tableau indexé de 150 éléments"),
    ("STAB-M06", corrupt_ttl, "any", "TTL sur champ non-Date + moniteur coupé"),
    ("STAB-M07", corrupt_validator, "any", "collection sans valideur"),
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", default=os.environ.get("BUNDLE_DIR"))
    parser.add_argument("--workdir")
    parser.add_argument("--expected",
                        default=str(CHECK_FINDINGS.with_name("expected.tsv")))
    args = parser.parse_args(argv)

    if not args.bundle or not Path(args.bundle).is_dir():
        print("Usage : --bundle DIR (bundle sain seedé)", file=sys.stderr)
        return 2

    workdir = Path(args.workdir or tempfile.mkdtemp(prefix="mg_l116_corrupt_"))
    workdir.mkdir(parents=True, exist_ok=True)
    sharded = bundle_is_sharded(args.bundle)

    print()
    print("  L11.6 — preuve de bascule par corruption (harnais = moteur)")
    print(f"  Bundle sain : {args.bundle}")
    print(f"  Shardé      : {sharded}")
    print(f"  Travail     : {workdir}")

    ok = True
    tested = 0
    skipped = 0
    for check_id, corrupt, scope, label in CORRUPTIONS:
        if scope == "sharded" and not sharded:
            skipped += 1
            print(f"  --  {check_id} : ignoré (bundle non shardé) — {label}")
            continue
        bundle = make_base(args.bundle, workdir, f"corrupt_{check_id}")
        corrupt(bundle)
        h = harnais_status(bundle, check_id, args.expected)
        m = moteur_status(bundle, check_id)
        switch = (h == "PASS" and m == "PASS")
        agree = (h == m)
        flag = "OK " if (switch and agree) else "KO "
        print(f"  {flag} {check_id} : harnais={h} moteur={m} — {label}")
        tested += 1
        if not (switch and agree):
            ok = False

    print()
    if ok:
        print(f"  RESULT: PASSED — {tested}/{tested} bascules prouvées"
              f"{f' ({skipped} hors périmètre non shardé)' if skipped else ''}, "
              "harnais = moteur")
        return 0
    print("  RESULT: FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
