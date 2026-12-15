#!/usr/bin/env python3
"""Preuve de bascule L11.5 — harnais ET moteur.

Principe (AGENTS.md R5) : on part d'un bundle seedé SAIN et on corrompt
volontairement la section d'un contrôle pour voir ce contrôle basculer en PASS
(finding confirmé). Un contrôle jamais vu échouer est une décoration.

Couverture : quatre contrôles L11.5.
  * STAB-M04 — History Store qui gonfle (taille on-disk injectée >= 1 Gio)
  * PERF-M10 — cache applicatif insuffisant (évictions applicatives injectées)
  * PERF-M11 — tickets réellement congestionnés (queueLength injecté > 0)
  * STAB-M05 — topologie PSA risquée (arbitre déclaré dans rs_conf)

Le script écrit les bundles corrompus dans un répertoire de travail et
appelle, pour chacun, le vérificateur du collecteur (check_findings.py) ET le
moteur (mg_report.py --json). Les deux doivent rendre le même statut pour le
contrôle ciblé.

Usage :
    python3 tests/mongo/proof-l115-corruption.py --bundle /tmp/mg_l11_5 \
        [--workdir /tmp/mg_l115_corrupt]
    BUNDLE_DIR=/tmp/mg_l11_5 python3 tests/mongo/proof-l115-corruption.py

Exit 0 si les quatre bascules sont prouvées et que harnais == moteur.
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


def node_file(bundle):
    """Renvoie le nom du node_*.json du primaire (le premier trouvé)."""
    for path in sorted(Path(bundle).glob("node_*.json")):
        return path.name
    raise RuntimeError("aucun node_*.json dans le bundle")


def make_base(source, workdir, name):
    dest = Path(workdir) / name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    return dest


def harnais_status(bundle, check_id):
    """Statut du contrôle via check_findings.py (PASS/FAIL/NA)."""
    proc = subprocess.run(
        [sys.executable, str(CHECK_FINDINGS), "--bundle", str(bundle)],
        capture_output=True, text=True,
    )
    # Analyse robuste : on cherche la ligne du contrôle.
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS", "FAIL", "SKIP") and parts[1] == check_id:
            return {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "NA"}[parts[0]]
    return "?"


def moteur_status(bundle, check_id):
    """Statut du contrôle via mg_report.py --json (doit égaler le harnais)."""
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


def corrupt_wired_tiger(bundle):
    """STAB-M04 / PERF-M10 : gonfle le HS et injecte des évictions applicatives."""
    name = node_file(bundle)
    data = load_json(Path(bundle) / name)
    extras = data.setdefault("wiredTigerExtras", {})
    # HS on-disk >= 1 Gio (HS_BLOAT_BYTES), HS en cache 30 % du cache.
    extras["history_store_on_disk_bytes"] = 2 * 1024 * 1024 * 1024
    extras["history_store_table_on_disk_size"] = 2 * 1024 * 1024 * 1024
    extras["used_bytes"] = 200_000_000
    extras["maximum_bytes_configured"] = 268435456
    extras["history_store_cache_bytes"] = int(0.30 * 268435456)
    # Évictions applicatives au-dessus du seuil (1000).
    extras["application_eviction_attempts"] = 50_000
    extras["application_modified_eviction_attempts"] = 12_000
    extras["operations_timed_out_waiting_for_space_in_cache"] = 7
    dump_json(Path(bundle) / name, data)
    refresh_integrity(bundle)


def corrupt_tickets(bundle):
    """PERF-M11 : file d'attente non nulle et temps en file >= 1 s."""
    name = node_file(bundle)
    data = load_json(Path(bundle) / name)
    tickets = data.setdefault("tickets", {})
    if not isinstance(tickets, dict):
        tickets = {}
        data["tickets"] = tickets
    tickets["source"] = "queues.execution"
    for branch in ("read", "write"):
        info = tickets.setdefault(branch, {})
        if not isinstance(info, dict):
            info = {}
            tickets[branch] = info
        info["queueLength"] = 42
        info["totalTimeQueuedMicros"] = 3_500_000
        info.setdefault("available", 0)
        info.setdefault("out", 4)
        info.setdefault("totalTickets", 4)
    dump_json(Path(bundle) / name, data)
    refresh_integrity(bundle)


def corrupt_psa(bundle):
    """STAB-M05 : un arbitre déclaré dans rs_conf."""
    path = Path(bundle) / "cluster_snapshot.json"
    data = load_json(path)
    rs_conf = data.get("rs_conf")
    if not isinstance(rs_conf, dict):
        rs_conf = {"_id": "rs0", "members": [], "settings": {}}
        data["rs_conf"] = rs_conf
    members = rs_conf.setdefault("members", [])
    members.append({
        "id": 99, "host": "mongo-arb:27017", "arbiterOnly": True,
        "buildIndexes": True, "hidden": False, "priority": 0, "votes": 1,
        "slaveDelay": 0, "tags": {},
    })
    rs_conf["arbiter_count"] = 1
    rs_conf["data_bearing_count"] = max(
        int(rs_conf.get("data_bearing_count") or 0), 2
    )
    settings = rs_conf.setdefault("settings", {})
    settings["writeConcernMajorityJournalDefault"] = False
    dump_json(path, data)
    refresh_integrity(bundle)


CORRUPTIONS = (
    ("STAB-M04", corrupt_wired_tiger, "History Store gonflé (2 Gio on-disk, 30 % du cache)"),
    ("PERF-M10", corrupt_wired_tiger, "évictions applicatives injectées (50 000) + expirations cache"),
    ("PERF-M11", corrupt_tickets, "queueLength=42 et temps en file 3,5 s"),
    ("STAB-M05", corrupt_psa, "arbitre déclaré dans rs_conf (PSA)"),
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", default=os.environ.get("BUNDLE_DIR"))
    parser.add_argument("--workdir")
    args = parser.parse_args(argv)

    if not args.bundle or not Path(args.bundle).is_dir():
        print("Usage : --bundle DIR (bundle sain seedé)", file=sys.stderr)
        return 2

    workdir = Path(args.workdir or tempfile.mkdtemp(prefix="mg_l115_corrupt_"))
    workdir.mkdir(parents=True, exist_ok=True)

    print()
    print("  L11.5 — preuve de bascule par corruption (harnais = moteur)")
    print(f"  Bundle sain : {args.bundle}")
    print(f"  Travail     : {workdir}")

    ok = True
    for check_id, corrupt, label in CORRUPTIONS:
        bundle = make_base(args.bundle, workdir, f"corrupt_{check_id}")
        corrupt(bundle)
        h = harnais_status(bundle, check_id)
        m = moteur_status(bundle, check_id)
        switch = (h == "PASS" and m == "PASS")
        agree = (h == m)
        flag = "OK " if (switch and agree) else "KO "
        print(f"  {flag} {check_id} : harnais={h} moteur={m} — {label}")
        if not (switch and agree):
            ok = False

    print()
    if ok:
        print("  RESULT: PASSED — 4/4 bascules prouvées, harnais = moteur")
        return 0
    print("  RESULT: FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
