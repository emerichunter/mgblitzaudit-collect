#!/usr/bin/env python3
"""Preuve de bascule L11.8 — contrôle STAB-M08 (flow control de réplication).

Principe (AGENTS.md R5) : on part d'un bundle réel de replica set
(`/tmp/mg_l11_7_rs`), on corrompt volontairement le bloc `serverStatus.flowControl`
d'un nœud porteur de données, et on vérifie que le harnais (`check_findings.py`)
ET le moteur (`mg_report.py --json`) basculent au même verdict.

Cas :
  1. primaire sain, tous isLagged=false            -> NA (aucun freinage, comme STAB-M02)
  2. secondaire porteur isLagged=true              -> PASS (finding)
  3. primaire porteur isLaggedCount=5              -> PASS (finding)
  4. ARBITRE (ni primaire ni secondaire) isLagged=true -> NA (arbitre ignoré)
  5. tous les node_*.json privés de flowControl, snapshot absent -> NA famille

Chaque corruption copie le bundle, altère les node_*.json / cluster_snapshot,
puis rafraîchit SHA256SUMS comme le collecteur.

Usage :
    python3 proof-l118-flowcontrol-corruption.py --bundle /tmp/mg_l11_7_rs
    BUNDLE_DIR=/tmp/mg_l11_7_rs python3 proof-l118-flowcontrol-corruption.py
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
MG_REPORT = Path(os.environ.get("MG_REPORT", "/root/work/mgblitz/engine/mg_report.py"))
CHECK_ID = "STAB-M08"


def load_json(path):
    with open(path, encoding="utf-8-sig") as handle:
        return json.load(handle)


def dump_json(path, data):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")


def refresh_integrity(bundle):
    """Recalcule SHA256SUMS et réécrit les entrées de manifest.json.

    Le moteur valide l'empreinte de CHAQUE fichier contre manifest.json : on
    recalcule donc les deux, exactement comme le collecteur.
    """
    root = Path(bundle)
    names = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in ("manifest.json", "SHA256SUMS"):
            continue
        names.append(rel)
    lines = [f"{hashlib.sha256((root / rel).read_bytes()).hexdigest()}  ./{rel}"
             for rel in names]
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


def node_files(bundle):
    return sorted(Path(bundle).glob("node_*.json"))


def make_base(source, workdir, name):
    dest = Path(workdir) / name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    return dest


def set_flow(data, *, is_lagged, count=0):
    flow = data.get("flowControl")
    if not isinstance(flow, dict):
        flow = {"enabled": True, "targetRateLimit": 1000000000}
        data["flowControl"] = flow
    flow["isLagged"] = is_lagged
    flow["isLaggedCount"] = count


def harnais_verdict(bundle, expected=None):
    args = [sys.executable, str(CHECK_FINDINGS), "--bundle", str(bundle)]
    if expected:
        args += ["--expected", str(expected)]
    proc = subprocess.run(args, capture_output=True, text=True)
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS", "FAIL", "SKIP", "NA") and parts[1] == CHECK_ID:
            # Le harnais imprime « SKIP ... NA famille » pour une famille absente :
            # on le normalise en NA pour comparer au moteur.
            return "NA" if parts[0] == "SKIP" else parts[0]
    return "ABSENT"


def moteur_verdict(bundle):
    proc = subprocess.run(
        [sys.executable, str(MG_REPORT), "--bundle", str(bundle), "--json"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return "ERR"
    report = json.loads(proc.stdout)
    for finding in report.get("findings", []):
        if finding.get("id") == CHECK_ID:
            return finding.get("status")
    return "?"


def proof_expected():
    """Copie d'expected.tsv où STAB-M08 est attendu PASS (finding recherché).

    Sur le bundle de référence, STAB-M08 est écrit NA (replica set sain). On
    force PASS pour que le harnais signale FAIL quand aucun frein n'est mesuré
    et PASS quand il l'est — la polarité de détection (PASS = finding).
    """
    src = (COLLECT_DIR / "tests" / "mongo" / "expected.tsv").read_text(encoding="utf-8").splitlines()
    out = []
    for line in src:
        fields = line.split("\t")
        if fields and fields[0] == CHECK_ID:
            fields[2] = "PASS"
            line = "\t".join(fields)
        out.append(line)
    path = Path(tempfile.mkdtemp(prefix="l118mg_expected_")) / "expected.tsv"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", default=os.environ.get("BUNDLE_DIR"))
    args = parser.parse_args(argv)
    if not args.bundle or not Path(args.bundle).is_dir():
        print("Usage : --bundle DIR (bundle replica set réel)", file=sys.stderr)
        return 2

    workdir = Path(tempfile.mkdtemp(prefix="l118mg_corrupt_"))
    expected = proof_expected()

    print()
    print("  L11.8 — preuve de bascule STAB-M08 (flow control, harnais = moteur)")
    print(f"  Bundle sain : {args.bundle}")
    print(f"  Travail     : {workdir}")
    print()

    ok = True

    def run(label, bundle, want):
        nonlocal ok
        h = harnais_verdict(bundle, expected)
        m = moteur_verdict(bundle)
        agree = (h == want and m == want)
        ok = ok and agree
        flag = "OK " if agree else "KO "
        print(f"  {flag} {CHECK_ID} attendu={want:4s} harnais={h:5s} moteur={m:5s} — {label}")

    # 1. Primaire sain : tous isLagged=false -> NA (aucun freinage).
    b = make_base(args.bundle, workdir, "sain")
    for path in node_files(b):
        data = load_json(path)
        if isinstance(data.get("repl"), dict) and data["repl"].get("isWritablePrimary"):
            set_flow(data, is_lagged=False, count=0)
            dump_json(path, data)
    refresh_integrity(b)
    run("primaire sain isLagged=false", b, "NA")

    # 2. Secondaire porteur isLagged=true -> PASS.
    b = make_base(args.bundle, workdir, "secondary_lagged")
    for path in node_files(b):
        data = load_json(path)
        if isinstance(data.get("repl"), dict) and data["repl"].get("secondary"):
            set_flow(data, is_lagged=True, count=3)
            dump_json(path, data)
            break
    refresh_integrity(b)
    run("secondaire porteur isLagged=true", b, "PASS")

    # 3. Primaire porteur isLaggedCount=5 -> PASS.
    b = make_base(args.bundle, workdir, "primary_count")
    for path in node_files(b):
        data = load_json(path)
        if isinstance(data.get("repl"), dict) and data["repl"].get("isWritablePrimary"):
            set_flow(data, is_lagged=False, count=5)
            dump_json(path, data)
            break
    refresh_integrity(b)
    run("primaire isLaggedCount=5", b, "PASS")

    # 4. Un seul nœud accentué joué comme ARBITRE -> ignoré, verdict sain NA.
    b = make_base(args.bundle, workdir, "arbiter_lagged")
    for path in node_files(b):
        data = load_json(path)
        data["repl"] = {"setName": data.get("repl", {}).get("setName", "rs0"),
                        "isWritablePrimary": False, "secondary": False}
        set_flow(data, is_lagged=True, count=9)
        dump_json(path, data)
    refresh_integrity(b)
    run("tous traités en arbitres, isLagged=true ignoré", b, "NA")

    # 5. flowControl retiré de tous les nœuds + snapshot absent -> NA famille.
    b = make_base(args.bundle, workdir, "no_flow")
    for path in node_files(b):
        data = load_json(path)
        data.pop("flowControl", None)
        dump_json(path, data)
    cluster_path = Path(b) / "cluster_snapshot.json"
    if cluster_path.exists():
        cluster = load_json(cluster_path)
        cluster["flow_control"] = {"_present": False,
                                   "_reason": "serverStatus.flowControl absent"}
        dump_json(cluster_path, cluster)
    refresh_integrity(b)
    run("flowControl absent (NA famille)", b, "NA")

    print()
    if ok:
        print("  RESULT: PASSED — 5 cas, harnais = moteur")
        return 0
    print("  RESULT: FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
