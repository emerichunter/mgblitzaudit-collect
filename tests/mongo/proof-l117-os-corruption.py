#!/usr/bin/env python3
"""Preuve de bascule L11.7 — contrôles OS Linux, harnais ET moteur.

Principe (AGENTS.md R5) : on part d'un bundle réel doté d'un dossier os/
collecté sur l'hôte, puis on corrompt volontairement la donnée d'un contrôle
pour le voir basculer en PASS (finding confirmé). Un contrôle jamais vu
échouer est une décoration.

Les cinq contrôles de la famille `mongo_l117` :
  * OS-M01 — THP mal réglées pour la version MongoDB (polarité inversée) :
      - Mongo 8.0 + THP=never  -> anti-pattern 8.0 -> PASS
      - Mongo 7.0 + THP=madvise -> anti-pattern 7.0 -> PASS
      - version inconnue       -> NA motivé
  * OS-M02 — vm.swappiness > 1
  * OS-M03 — readahead > 256 Ko
  * OS-M04 — horloge non synchronisée (synchronized=false)
  * OS-M05 — NUMA >= 2 nœuds, mode default (sans interleave)

Chaque corruption copie le bundle, altère le ou les os/os_*.json, puis
rafraîchit SHA256SUMS et manifest.json exactement comme le collecteur. Le
script appelle ensuite le vérificateur du collecteur (check_findings.py) ET
le moteur (mg_report.py --json) : les deux doivent rendre le même statut.

Un dernier cas vérifie le NA famille : bundle sans dossier os/ -> les cinq
contrôles sortent en NA hors décompte, jamais un PASS silencieux.

Usage :
    python3 tests/mongo/proof-l117-os-corruption.py --bundle /tmp/mg_l11_7_rs \
        [--workdir /tmp/mg_l117_corrupt]
    BUNDLE_DIR=/tmp/mg_l11_7_rs python3 tests/mongo/proof-l117-os-corruption.py

Exit 0 si les cinq bascules sont prouvées, que harnais == moteur et que le
cas « sans os/ » rend bien cinq NA famille.
"""

import argparse
import glob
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
MG_REPORT = Path(
    os.environ.get("MG_REPORT", "/root/work/mgblitz/engine/mg_report.py")
)
OS_CHECKS = ("OS-M01", "OS-M02", "OS-M03", "OS-M04", "OS-M05")


def load_json(path):
    with open(path, encoding="utf-8-sig") as handle:
        return json.load(handle)


def dump_json(path, data):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")


def refresh_integrity(bundle):
    """Recalcule SHA256SUMS (récursif, os/ inclus) puis réécrit manifest.json."""
    root = Path(bundle)
    names = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in ("manifest.json", "SHA256SUMS"):
            continue
        names.append(rel)
    lines = []
    for rel in names:
        digest = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        lines.append(f"{digest}  ./{rel}")
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")

    manifest_path = root / "manifest.json"
    manifest = load_json(manifest_path)
    files = []
    for rel in names + ["SHA256SUMS"]:
        path = root / rel
        files.append({
            "name": rel,
            "size_bytes": path.stat().st_size,
            "modified": manifest.get("generated_at") or "",
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        })
    manifest["files"] = files
    dump_json(manifest_path, manifest)


def os_files(bundle):
    return sorted(Path(bundle).glob("os/os_*.json"))


def mutate_os(bundle, mutator):
    """Applique mutator(data, bundle) à chaque os/os_*.json."""
    for path in os_files(bundle):
        data = load_json(path)
        mutator(data, bundle)
        dump_json(path, data)
    if not os_files(bundle):
        raise RuntimeError("bundle sans os/os_*.json : corruption impossible")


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
        # INFO = verdict réel imprimé pour une famille conditionnelle présente
        # (os/ dans le bundle) ; PASS/FAIL/SKIP = décompte classique.
        if (len(parts) >= 2 and parts[0] in ("PASS", "FAIL", "SKIP", "INFO")
                and parts[1] == check_id):
            # La ligne INFO intercale le verdict : « INFO OS-M01 : … — verdict réel PASS (…) »
            if parts[0] == "INFO":
                if "verdict réel PASS" in line:
                    return "PASS"
                if "verdict réel FAIL" in line:
                    return "FAIL"
                return "NA"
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


# ---------------------------------------------------------------------------
# Corruptions
# ---------------------------------------------------------------------------

def corrupt_thp_mongo8(data, _bundle):
    """OS-M01 : Mongo 8.0 + THP=never = anti-pattern 8.0."""
    data["thp"] = {"available": True, "enabled": "never", "defrag": "never",
                   "raw": {"enabled": "always [madvise] never",
                           "defrag": "always defer defer+madvise [madvise] never"}}
    data.setdefault("mongo", {})["version"] = "8.0"
    data["mongo"]["major_version"] = 8


def corrupt_thp_mongo7(data, _bundle):
    """OS-M01 : Mongo 7.0 + THP=madvise = anti-pattern 7.0 (polarité inverse)."""
    data["thp"] = {"available": True, "enabled": "madvise", "defrag": "madvise",
                   "raw": {"enabled": "always [madvise] never",
                           "defrag": "always defer defer+madvise [madvise] never"}}
    data.setdefault("mongo", {})["version"] = "7.0"
    data["mongo"]["major_version"] = 7


def corrupt_thp_unknown_version(data, bundle):
    """OS-M01 : version MongoDB inconnue -> NA motivé, jamais PASS/FAIL.

    Il faut retirer la version AUSSI du manifeste : le contrôle reprend la
    majeure du manifeste quand os.mongo est vide. Sans cette corruption, il
    retomberait sur 8.0 et rendrait un verdict (faux PASS).
    """
    data["thp"] = {"available": True, "enabled": "never", "defrag": "never",
                   "raw": {"enabled": "always [madvise] never", "defrag": "never"}}
    data["mongo"] = {"version": None, "major_version": None}
    manifest_path = Path(bundle) / "manifest.json"
    manifest = load_json(manifest_path)
    manifest.pop("mongodb_version", None)
    manifest.pop("major_version", None)
    manifest.pop("minor_version", None)
    dump_json(manifest_path, manifest)


def corrupt_swappiness(data, _bundle):
    data["swappiness"] = 60


def corrupt_readahead(data, _bundle):
    devices = data.get("devices") or []
    if not devices:
        devices = [{"device": "sda", "read_ahead_kb": None, "rotational": False}]
        data["devices"] = devices
    for device in devices:
        device["read_ahead_kb"] = 4096
    data["read_ahead"] = {"available": True, "devices": devices}


def corrupt_ntp(data, _bundle):
    data["ntp"] = {"method": "chrony", "synchronized": False,
                   "state": "Not synchronised", "reference": "7F7F0101"}


def corrupt_numa_default_multi(data, _bundle):
    data["numa"] = {"available": True, "nodes": 2, "mode": "default",
                    "mode_inferred": False, "mode_source": "numactl --show"}


def corrupt_numa_interleave_multi(data, _bundle):
    """Contre-épreuve : multi-NUMA AVEC interleave n'est pas un finding."""
    data["numa"] = {"available": True, "nodes": 2, "mode": "interleave",
                    "mode_inferred": False, "mode_source": "numactl --show"}


CORRUPTIONS = (
    ("OS-M01", corrupt_thp_mongo8, "PASS", "MongoDB 8.0 + THP=never (anti-pattern 8.0)"),
    ("OS-M01", corrupt_thp_mongo7, "PASS", "MongoDB 7.0 + THP=madvise (anti-pattern 7.0)"),
    ("OS-M01", corrupt_thp_unknown_version, "NA", "version MongoDB inconnue -> NA motivé"),
    ("OS-M02", corrupt_swappiness, "PASS", "vm.swappiness=60"),
    ("OS-M03", corrupt_readahead, "PASS", "read_ahead_kb=4096 (> 256 Ko)"),
    ("OS-M04", corrupt_ntp, "PASS", "chrony Not synchronised"),
    ("OS-M05", corrupt_numa_default_multi, "PASS", "2 nœuds NUMA, mode default"),
    ("OS-M05", corrupt_numa_interleave_multi, "FAIL", "2 nœuds NUMA avec interleave (pas un finding)"),
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", default=os.environ.get("BUNDLE_DIR"))
    parser.add_argument("--workdir")
    parser.add_argument("--expected",
                        default=str(COLLECT_DIR / "tests" / "mongo" / "expected.tsv"))
    args = parser.parse_args(argv)

    if not args.bundle or not Path(args.bundle).is_dir():
        print("Usage : --bundle DIR (bundle réel avec dossier os/)", file=sys.stderr)
        return 2

    expected = Path(args.expected)
    if not expected.is_file():
        print(f"expected.tsv introuvable : {expected}", file=sys.stderr)
        return 2

    workdir = Path(args.workdir or tempfile.mkdtemp(prefix="mg_l117_corrupt_"))
    workdir.mkdir(parents=True, exist_ok=True)

    print()
    print("  L11.7 — preuve de bascule des contrôles OS (harnais = moteur)")
    print(f"  Bundle sain : {args.bundle}")
    print(f"  Travail     : {workdir}")
    print()

    ok = True
    cases = 0
    for index, (check_id, corrupt, target, label) in enumerate(CORRUPTIONS):
        bundle = make_base(args.bundle, workdir, f"corrupt_{index:02d}_{check_id}")
        mutate_os(bundle, corrupt)
        refresh_integrity(bundle)
        h = harnais_status(bundle, check_id, expected)
        m = moteur_status(bundle, check_id)
        cases += 1
        switch = (h == target and m == target)
        agree = (h == m)
        flag = "OK " if (switch and agree) else "KO "
        print(f"  {flag} {check_id} attendu={target} harnais={h} moteur={m} — {label}")
        if not (switch and agree):
            ok = False

    # Cas « sans os/ » : NA famille motivé, jamais un PASS silencieux.
    stripped = make_base(args.bundle, workdir, "no_os")
    os_dir = Path(stripped) / "os"
    quarantine = Path(workdir) / "no_os_os_quarantine"
    if os_dir.is_dir():
        if quarantine.exists():
            shutil.rmtree(quarantine)
        shutil.move(str(os_dir), str(quarantine))
    refresh_integrity(stripped)
    no_os_ok = True
    for check_id in OS_CHECKS:
        h = harnais_status(stripped, check_id, expected)
        m = moteur_status(stripped, check_id)
        agree = (h == m == "NA")
        flag = "OK " if agree else "KO "
        print(f"  {flag} {check_id} sans os/ : harnais={h} moteur={m} — NA famille attendu")
        if not agree:
            no_os_ok = False
    if not no_os_ok:
        ok = False

    print()
    if ok:
        print(
            f"  RESULT: PASSED — {cases}/{cases} bascules prouvées, {len(OS_CHECKS)} NA famille "
            "prouvés, harnais = moteur"
        )
        return 0
    print("  RESULT: FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
