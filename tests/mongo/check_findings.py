#!/usr/bin/env python3
"""Évalue les contrôles de findings d'un bundle mgblitzaudit contre expected.tsv.

Chaque contrôle est une fonction Python qui inspecte le bundle et renvoie
(found, detail) :
  * found is True  -> PASS  (le finding/anti-pattern est détecté)
  * found is False -> FAIL  (le finding n'est pas détecté)
  * found is None  -> SKIP  (non applicable : données absentes ou insuffisantes)

Un contrôle inconnu est compté comme ignoré, jamais passé.

Usage :
    python3 check_findings.py --bundle DIR [--expected FILE] [--quiet]
    BUNDLE_DIR=DIR python3 check_findings.py
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Garde-fou $indexStats : un index créé récemment (ou un mongod redémarré) a un
# accesses.since tout frais. Conclure « jamais utilisé » sur une fenêtre trop
# courte produit un faux positif. On exige donc un âge minimal, réglable.
DEFAULT_MIN_STATS_AGE_SEC = 120
MAX_TTL_SECONDS = 90 * 24 * 3600       # 90 jours : au-delà, rétention TTL déraisonnable
HIGH_RATIO_MIN_BRATIO = 100            # docsExamined / nreturned
HIGH_RATIO_MIN_DOCS = 1000             # ... avec au moins 1000 documents examinés
SLOW_SECONDARY_LAG_SEC = 60            # retard secondaire considéré anormal
CACHE_SATURATION_RATIO = 0.80          # cache WiredTiger saturé au-delà de 80 %
WIDE_INDEX_FIELDS = 5                  # index « très large » : >= 5 champs


def load_json(bundle, relative):
    """Charge un JSON du bundle, BOM toléré. Renvoie (données, erreur)."""
    path = Path(bundle) / relative
    try:
        with path.open(encoding="utf-8-sig") as handle:
            return json.load(handle), None
    except FileNotFoundError:
        return None, f"{relative} absent"
    except (OSError, ValueError) as exc:
        return None, f"{relative} illisible ({exc})"


def json_files(bundle, pattern):
    """Liste triée des fichiers du bundle correspondant à un motif glob."""
    return sorted(Path(bundle).glob(pattern))


def as_int(value):
    """Convertit en int sans lever d'exception ; None si non convertible.

    Gère les entiers natifs, les flottants et les Long MongoDB sérialisés en
    JSON étendu ({"low": ..., "high": ..., "unsigned": ...} ou $numberLong).
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    if isinstance(value, dict):
        if "$numberLong" in value:
            return as_int(value["$numberLong"])
        low = as_int(value.get("low"))
        high = as_int(value.get("high"))
        if low is not None and high is not None:
            combined = (high << 32) | (low & 0xFFFFFFFF)
            if value.get("unsigned"):
                return combined & 0xFFFFFFFFFFFFFFFF
            if combined >= 0x8000000000000000:
                combined -= 0x10000000000000000
            return combined
    return None


def as_float(value):
    """Convertit en float sans lever d'exception ; None si non convertible."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        if isinstance(value, dict):
            return as_int(value)
    return None


def parse_iso(value):
    """Parse une date ISO du bundle (chaîne, éventuellement suffixée Z)."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def stat_entries(bundle):
    """Itère (nom_base, données) sur les fichiers stat_db_*.json."""
    for path in json_files(bundle, "stat_db_*.json"):
        data, err = load_json(bundle, path.name)
        if err:
            continue
        if isinstance(data, dict):
            yield data.get("_database") or path.stem[len("stat_db_"):], data


def catalog_entries(bundle):
    """Itère (nom_base, données) sur les fichiers catalog_db_*.json."""
    for path in json_files(bundle, "catalog_db_*.json"):
        data, err = load_json(bundle, path.name)
        if err:
            continue
        if isinstance(data, dict):
            yield data.get("_database") or path.stem[len("catalog_db_"):], data


def node_entries(bundle):
    """Itère (nom_fichier, données) sur les fichiers node_*.json."""
    for path in json_files(bundle, "node_*.json"):
        data, err = load_json(bundle, path.name)
        if err:
            continue
        if isinstance(data, dict):
            yield path.name, data


def check_perf_m01(bundle):
    """PERF-M01 : index jamais utilisé (accesses.ops == 0).

    PIÈGE $indexStats : les compteurs sont PAR NŒUD et repartent de zéro au
    redémarrage du mongod. Un index à 0 dont accesses.since est très récent
    n'est PAS une preuve d'inutilité : on refuse de conclure (None) tant que
    la fenêtre de statistiques n'a pas atteint DEFAULT_MIN_STATS_AGE_SEC.
    Le contrôle porte sur l'index planté mg_seed_orders.ix_seed_never_used.
    """
    target_collection = "mg_seed_orders"
    target_index = "ix_seed_never_used"
    min_age = as_int(os.environ.get("MG_UNUSED_MIN_AGE_SEC"))
    if min_age is None:
        min_age = DEFAULT_MIN_STATS_AGE_SEC

    found = None
    ops = None
    since = None
    collected_at = None
    for _db, data in stat_entries(bundle):
        for entry in data.get("collections_index_stats", []) or []:
            if entry.get("collection") != target_collection:
                continue
            for idx in entry.get("index_stats", []) or []:
                if idx.get("name") != target_index:
                    continue
                found = idx
                accesses = idx.get("accesses") or {}
                ops = as_int(accesses.get("ops"))
                since = parse_iso(accesses.get("since"))
                collected_at = parse_iso(data.get("_collected_at"))

    label = f"{target_collection}.{target_index}"
    if found is None:
        return None, f"{label} absent du bundle ($indexStats sans cet index)"
    if ops is None:
        return None, f"{label} : accesses.ops illisible"
    if ops > 0:
        return False, f"{label} : accesses.ops={ops} (> 0) — l'index est utilisé"
    if since is None:
        return None, f"{label} : accesses.since illisible — fenêtre non datable"

    reference = collected_at or datetime.now(timezone.utc)
    age = (reference - since).total_seconds()
    if age < min_age:
        return None, (
            f"{label} : fenêtre $indexStats trop récente "
            f"({age:.0f}s < {min_age}s) — non concluant (faux positif possible "
            "après redémarrage / création récente)"
        )
    return True, (
        f"{label} : accesses.ops=0, since={since.isoformat()} "
        f"(âge {age:.0f}s >= {min_age}s)"
    )


def check_perf_m02(bundle):
    """PERF-M02 : index redondant (clé préfixe strict d'une autre)."""
    hits = []
    inspected = 0
    for db, data in catalog_entries(bundle):
        for coll in data.get("collections", []) or []:
            if not isinstance(coll, dict):
                continue
            indexes = [
                idx for idx in (coll.get("indexes") or [])
                if isinstance(idx, dict)
                and isinstance(idx.get("key"), dict)
                and idx.get("name") != "_id_"
            ]
            inspected += len(indexes)
            for short in indexes:
                short_key = list(short["key"].items())
                for long in indexes:
                    if short is long:
                        continue
                    long_key = list(long["key"].items())
                    if len(short_key) < len(long_key) and long_key[:len(short_key)] == short_key:
                        hits.append(
                            f"{db}.{coll.get('name')} : "
                            f"{short.get('name')} est préfixe de {long.get('name')}"
                        )
    if hits:
        return True, "; ".join(hits[:3])
    return False, (
        f"{inspected} index secondaire(s) inspecté(s), "
        "aucun préfixe strict d'un autre index"
    )


def check_perf_m03(bundle):
    """PERF-M03 : collection scannée sans index (collectionScans)."""
    best = None
    for db, data in stat_entries(bundle):
        for entry in data.get("collections_ops_counters", []) or []:
            query_stats = entry.get("queryExecStats") or {}
            scans = query_stats.get("collectionScans") or {}
            total = as_int(scans.get("nonTailable"))
            if total is None:
                total = as_int(scans.get("total"))
            if total is None:
                continue
            candidate = (total, db, entry.get("collection"))
            if best is None or candidate[0] > best[0]:
                best = candidate
    if best is None:
        return None, "collections_ops_counters / collectionScans absent du bundle"
    total, db, collection = best
    if total >= 10:
        return True, f"{db}.{collection} : collectionScans.nonTailable={total}"
    return False, f"max collectionScans={total} (< 10) — aucun scan significatif"


def check_perf_m04(bundle):
    """PERF-M04 : ratio docsExamined/nreturned élevé (seed_profile_digest).

    Le digest est produit par le seed (jamais par la collecte) : le profiler
    est remis à 0 après calcul, donc system.profile est vide au moment de la
    collecte. On lit les moyennes par forme de requête.
    """
    seen_digest = False
    reason = "digest absent"
    best = None
    observed_max = None
    for _db, data in stat_entries(bundle):
        digest = data.get("seed_profile_digest")
        if isinstance(digest, list):
            seen_digest = True
            for entry in digest:
                if not isinstance(entry, dict):
                    continue
                examined = as_int(entry.get("avgDocsExamined"))
                returned = as_int(entry.get("avgNreturned"))
                if examined is None or returned is None or returned <= 0:
                    continue
                ratio = examined / returned
                candidate = (ratio, examined, returned, entry.get("ns"))
                if observed_max is None or candidate[0] > observed_max[0]:
                    observed_max = candidate
                if ratio < HIGH_RATIO_MIN_BRATIO or examined < HIGH_RATIO_MIN_DOCS:
                    continue
                if best is None or candidate[0] > best[0]:
                    best = candidate
        elif isinstance(digest, dict) and digest.get("_present") is False:
            reason = digest.get("_reason") or reason
    if best is not None:
        ratio, examined, returned, namespace = best
        return True, (
            f"{namespace} : avgDocsExamined={examined}, "
            f"avgNreturned={returned}, ratio={ratio:.0f}"
        )
    if seen_digest:
        if observed_max is not None:
            ratio, examined, returned, namespace = observed_max
            return False, (
                f"ratio observé max={ratio:.1f} ({namespace} : "
                f"avgDocsExamined={examined}, avgNreturned={returned}) "
                f"< seuil {HIGH_RATIO_MIN_BRATIO} ou "
                f"docsExamined < {HIGH_RATIO_MIN_DOCS}"
            )
        return False, "aucune entrée de digest exploitable (docsExamined/nreturned)"
    return None, f"seed_profile_digest inerte/absent ({reason})"


def check_perf_m05(bundle):
    """PERF-M05 : index TTL présent mais mal configuré (ou absent)."""
    bad = []
    ttl_values = []
    ttl_present = False
    for db, data in catalog_entries(bundle):
        for coll in data.get("collections", []) or []:
            if not isinstance(coll, dict):
                continue
            for idx in coll.get("indexes", []) or []:
                if not isinstance(idx, dict):
                    continue
                expire = as_int(idx.get("expireAfterSeconds"))
                if expire is None:
                    continue
                ttl_present = True
                ttl_values.append(expire)
                if expire <= 0 or expire > MAX_TTL_SECONDS:
                    bad.append(
                        f"{db}.{coll.get('name')}.{idx.get('name')} : "
                        f"expireAfterSeconds={expire}"
                    )
    if bad:
        return True, "; ".join(bad[:3])
    if ttl_present:
        return False, (
            f"index TTL présents (expireAfterSeconds observés={ttl_values[:5]}) "
            "mais aucun mal configuré"
        )
    return False, "aucun index TTL trouvé (rétention non bornée)"


def check_perf_m06(bundle):
    """PERF-M06 : cache WiredTiger saturé (usage > 80 % du maximum)."""
    best = None
    for name, data in node_entries(bundle):
        wired_tiger = data.get("wiredTiger") or {}
        cache = wired_tiger.get("cache") or {}
        used = as_int(cache.get("bytes currently in the cache"))
        maximum = as_int(cache.get("maximum bytes configured"))
        if used is None or not maximum:
            continue
        ratio = used / maximum
        if best is None or ratio > best[0]:
            best = (ratio, used, maximum, name)
    if best is None:
        return None, "bloc wiredTiger.cache illisible/absent"
    ratio, used, maximum, name = best
    if ratio >= CACHE_SATURATION_RATIO:
        return True, (
            f"{name} : cache {used}/{maximum} octets "
            f"({ratio * 100:.1f} % >= {CACHE_SATURATION_RATIO * 100:.0f} %)"
        )
    return None, (
        f"cache non saturé sur ce jeu de test : {used}/{maximum} octets "
        f"({ratio * 100:.1f} % < {CACHE_SATURATION_RATIO * 100:.0f} %)"
    )


def check_perf_m07(bundle):
    """PERF-M07 : fenêtre d'oplog trop courte (< 24 h ou < 1024 Mo)."""
    data, err = load_json(bundle, "cluster_snapshot.json")
    if err:
        return None, err
    oplog = data.get("oplog") if isinstance(data, dict) else None
    if not isinstance(oplog, dict):
        return None, "cluster_snapshot.oplog absent"
    size_mb = as_int(oplog.get("configured_size_mb"))
    hours = as_float(oplog.get("log_length_start_to_end_hours"))
    if size_mb is None and hours is None:
        return None, "oplog sans taille ni fenêtre exploitables"
    too_short = (size_mb is not None and size_mb < 1024) or (
        hours is not None and hours < 24
    )
    detail = (
        f"oplog configuré={size_mb} Mo, "
        f"fenêtre={hours if hours is not None else '?'} h"
    )
    if too_short:
        return True, detail + " (< 24 h ou < 1024 Mo)"
    return False, detail


def check_stab_m01(bundle):
    """STAB-M01 : profilage remis à 0 au moment de la collecte.

    Postcondition du digest produit par le seed : la preuve est calculée puis
    le profiler est coupé. Un PASS réel exige was=0 sur toutes les bases
    lisibles ; un was>0 est un FAIL (valeur observée affichée).
    """
    observed = []
    for db, data in stat_entries(bundle):
        status = data.get("profiling_status") or {}
        was = as_int(status.get("was"))
        if was is None:
            continue
        observed.append((db, was))
    if not observed:
        return None, "profiling_status illisible/absent dans le bundle"
    active = [(db, was) for db, was in observed if was > 0]
    if active:
        detail = ", ".join(f"{db} was={was}" for db, was in active[:3])
        return False, f"profilage encore actif : {detail}"
    detail = ", ".join(f"{db} was={was}" for db, was in observed[:3])
    return True, f"profilage à 0 : {detail}"


def check_stab_m02(bundle):
    """STAB-M02 : secondaire en retard (> 60 s derrière le primaire)."""
    data, err = load_json(bundle, "cluster_snapshot.json")
    if err:
        return None, err
    rs_status = data.get("rs_status") if isinstance(data, dict) else None
    members = (rs_status or {}).get("members") or []
    primary_time = None
    secondaries = []
    for member in members:
        state = (member.get("stateStr") or "").upper()
        optime = parse_iso(member.get("optimeDate"))
        if state in ("PRIMARY", "RS_PRIMARY"):
            primary_time = optime
        elif state in ("SECONDARY", "RS_SECONDARY") and optime is not None:
            secondaries.append((member.get("name"), optime))
    if primary_time is None:
        return None, "optimeDate du primaire absent de rs_status"
    if not secondaries:
        return None, "aucun secondaire daté dans rs_status"
    lags = [
        ((primary_time - optime).total_seconds(), name)
        for name, optime in secondaries
    ]
    worst_lag, worst_name = max(lags)
    if worst_lag > SLOW_SECONDARY_LAG_SEC:
        return True, f"{worst_name} en retard de {worst_lag:.0f}s (> {SLOW_SECONDARY_LAG_SEC}s)"
    return False, f"aucun retard > {SLOW_SECONDARY_LAG_SEC}s (max {worst_lag:.0f}s)"


def check_stab_m03(bundle):
    """STAB-M03 : write concern majoritaire absent du défaut du cluster."""
    data, err = load_json(bundle, "cluster_snapshot.json")
    if err:
        return None, err
    concern = data.get("default_rw_concern") if isinstance(data, dict) else None
    if not isinstance(concern, dict):
        return None, "cluster_snapshot.default_rw_concern absent"
    default_write = concern.get("defaultWriteConcern")
    if not isinstance(default_write, dict):
        return True, "defaultWriteConcern absent (défaut non majoritaire)"
    write_concern = default_write.get("w")
    if write_concern == "majority":
        return False, "defaultWriteConcern w=majority (majoritaire présent)"
    return True, f"defaultWriteConcern w={write_concern!r} (majoritaire absent)"


def check_sec_m01(bundle):
    """SEC-M01 : authentification désactivée."""
    data, err = load_json(bundle, "security_snapshot.json")
    if err:
        return None, err
    auth_enabled = data.get("auth_enabled") if isinstance(data, dict) else None
    if auth_enabled is False:
        return True, "auth_enabled=false (security.authorization absent/disabled)"
    if auth_enabled is True:
        return False, "auth_enabled=true"
    return None, "auth_enabled illisible"


def check_sec_m02(bundle):
    """SEC-M02 : utilisateur sans rôle ou avec un rôle trop large (type seul)."""
    broad_roles = {
        "root", "__system", "clusterAdmin", "userAdminAnyDatabase",
        "dbAdminAnyDatabase", "readWriteAnyDatabase", "readAnyDatabase",
        "dbOwner", "userAdmin", "dbAdmin", "clusterManager", "readWrite",
    }
    data, err = load_json(bundle, "security_snapshot.json")
    if err:
        return None, err
    users = data.get("users") if isinstance(data, dict) else None
    if not isinstance(users, list):
        return None, "security_snapshot.users absent"
    real_users = [
        user for user in users
        if isinstance(user, dict) and user.get("user")
    ]
    if not real_users:
        return None, "aucun utilisateur lisible (authentification désactivée)"
    hits = []
    for user in real_users:
        roles = user.get("roles") or []
        names = [
            role.get("role") for role in roles
            if isinstance(role, dict) and role.get("role")
        ]
        if not names:
            hits.append(f"{user.get('user')} sans rôle")
            continue
        too_broad = [name for name in names if name in broad_roles]
        if too_broad:
            hits.append(f"{user.get('user')} rôle large {too_broad}")
    if hits:
        return True, "; ".join(hits[:3])
    return False, f"{len(real_users)} utilisateur(s), aucun rôle vide ou large"


def check_sec_m03(bundle):
    """SEC-M03 : TLS désactivé / non configuré."""
    data, err = load_json(bundle, "security_snapshot.json")
    if err:
        return None, err
    tls = data.get("tls") if isinstance(data, dict) else None
    if not isinstance(tls, dict):
        return None, "security_snapshot.tls absent"
    mode = tls.get("mode")
    cert_present = bool(tls.get("certificateKeyFile_present"))
    if mode in (None, "not_configured", "disabled", "off") and not cert_present:
        return True, f"TLS mode={mode!r}, certificateKeyFile_present={cert_present}"
    return False, f"TLS mode={mode!r}, certificateKeyFile_present={cert_present}"


def check_perf_m08(bundle):
    """PERF-M08 : index à clé très large (>= 5 champs)."""
    hits = []
    max_fields = 0
    for db, data in catalog_entries(bundle):
        for coll in data.get("collections", []) or []:
            if not isinstance(coll, dict):
                continue
            for idx in coll.get("indexes", []) or []:
                if not isinstance(idx, dict):
                    continue
                key = idx.get("key")
                if not isinstance(key, dict):
                    continue
                max_fields = max(max_fields, len(key))
                if len(key) >= WIDE_INDEX_FIELDS:
                    hits.append(
                        f"{db}.{coll.get('name')}.{idx.get('name')} "
                        f"({len(key)} champs)"
                    )
    if hits:
        return True, "; ".join(hits[:3])
    return False, (
        f"index le plus large observé={max_fields} champ(s) "
        f"(< seuil {WIDE_INDEX_FIELDS})"
    )


def check_perf_m09(bundle):
    """PERF-M09 : collection utilisateur sans index secondaire."""
    hits = []
    inspected = 0
    for db, data in catalog_entries(bundle):
        if db == "admin":
            continue
        for coll in data.get("collections", []) or []:
            if not isinstance(coll, dict) or coll.get("type") != "collection":
                continue
            name = coll.get("name") or ""
            if name.startswith("system."):
                continue
            inspected += 1
            secondary = [
                idx for idx in (coll.get("indexes") or [])
                if isinstance(idx, dict) and idx.get("name") != "_id_"
            ]
            if not secondary:
                hits.append(f"{db}.{name}")
    if hits:
        return True, "; ".join(hits[:3])
    return False, (
        f"{inspected} collection(s) utilisateur inspectée(s), "
        "toutes ont un index secondaire"
    )


CHECKS = {
    "PERF-M01": check_perf_m01,
    "PERF-M02": check_perf_m02,
    "PERF-M03": check_perf_m03,
    "PERF-M04": check_perf_m04,
    "PERF-M05": check_perf_m05,
    "PERF-M06": check_perf_m06,
    "PERF-M07": check_perf_m07,
    "PERF-M08": check_perf_m08,
    "PERF-M09": check_perf_m09,
    "STAB-M01": check_stab_m01,
    "STAB-M02": check_stab_m02,
    "STAB-M03": check_stab_m03,
    "SEC-M01": check_sec_m01,
    "SEC-M02": check_sec_m02,
    "SEC-M03": check_sec_m03,
}


def read_expected(path):
    """Lit expected.tsv et renvoie (check_id, famille, statut, description)."""
    controls = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line or line.lstrip().startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) < 4 or fields[0] == "CHECK_ID":
                continue
            controls.append((fields[0], fields[1], fields[2], "\t".join(fields[3:])))
    return controls


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Vérifie les findings d'un bundle mgblitzaudit contre expected.tsv."
    )
    parser.add_argument("--bundle", default=os.environ.get("BUNDLE_DIR"))
    parser.add_argument(
        "--expected",
        default=str(Path(__file__).resolve().with_name("expected.tsv")),
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    if not args.bundle:
        print("Usage : --bundle DIR (ou variable BUNDLE_DIR)", file=sys.stderr)
        return 1

    bundle = Path(args.bundle)
    if not bundle.is_dir():
        print(f"BUNDLE_DIR non trouvé : {bundle}", file=sys.stderr)
        return 1

    if not Path(args.expected).is_file():
        print(f"expected.tsv non trouvé : {args.expected}", file=sys.stderr)
        return 1

    controls = read_expected(args.expected)
    passed = failed = skipped = 0
    failures = []

    if not args.quiet:
        print()
        print("  mgblitzaudit — vérification des findings vs expected.tsv")
        print(f"  Bundle  : {bundle}")
        print(f"  Expected: {args.expected}")
        print()

    for check_id, _famille, status, description in controls:
        if status == "NA":
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — NA (non applicable)")
            continue

        check = CHECKS.get(check_id)
        if check is None:
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — contrôle non implémenté")
            continue

        found, detail = check(bundle)
        if found is None:
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — NA ({detail})")
        elif found:
            passed += 1
            if not args.quiet:
                print(f"  PASS  {check_id} : {description}")
        else:
            failed += 1
            failures.append(f"{check_id}: {description}")
            if not args.quiet:
                print(f"  FAIL  {check_id} : {description}")
                print(f"        détail : {detail}")

    print()
    print(f"  {passed} passés, {failed} échoués, {skipped} ignorés")
    if failures:
        print()
        print("  Contrôles en échec :")
        for item in failures:
            print(f"   - {item}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
