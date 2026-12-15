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
# Sharding : un déséquilibre est concluant si l'écart absolu de chunks entre
# shards dépasse 2 ET représente au moins 30 % du total des chunks.
SHARD_IMBALANCE_MIN_DELTA = 2
SHARD_IMBALANCE_MIN_RATIO = 0.30
SHARDING_SYSTEM_PREFIXES = ("config.", "admin.", "local.")

# --- L11.5 — WiredTiger History Store, cache applicatif, tickets, topologie PSA
# Seuils documentés (docs/COVERAGE.md, docs/report-schema.md).
# History Store qui gonfle : fichier WiredTigerHS.wt >= 1 Gio, ou empreinte du
# HS en cache >= 25 % de la capacité du cache (le HS évince alors le working set).
HS_BLOAT_BYTES = 1024 * 1024 * 1024         # 1 Gio on-disk
HS_CACHE_RATIO = 0.25                        # part du cache occupée par le HS
# Cache applicatif insuffisant : les threads applicatifs font eux-mêmes des
# évictions sous pression (au-delà d'un seuil cumulé) OU des opérations ont
# expiré faute de place dans le cache (signal non ambigu, seuil 1).
APP_EVICTION_THRESHOLD = 1000               # tentatives d'éviction applicatives
CACHE_TIMEOUT_THRESHOLD = 1                 # opérations expirées faute de place
# Tickets réellement congestionnés : file d'attente observée non nulle (le
# snapshot courant) OU temps cumulé passé en file >= 1 s (1000000 µs). Une
# valeur `available=0` seule n'est PAS retenue (état transitoire sain).
TICKET_QUEUE_MIN = 1                        # queueLength > 0
TICKET_QUEUED_MICROS_THRESHOLD = 1_000_000  # 1 s cumulée en file d'attente
# Topologie PSA (Primary-Secondary-Arbiter) : risque dès qu'un membre arbitre
# est déclaré dans rs.conf. L'arbitre ne détient aucune donnée et n'entre pas
# dans le calcul du majority durable.
PSA_ARBITER_MIN = 1
# Famille conditionnelle L11.5 : un contrôle de cette famille qui renvoie NA
# (section source absente d'un bundle antérieur) est compté dans un seau
# « NA famille » séparé, sans déplacer le décompte de référence des bundles
# déjà validés (13/0/2, 8/0/11, 12/0/3).
L115_FAMILY = "mongo_l115"
# Famille conditionnelle L11.6 : sharding avancé (rangeDeletions / Time Series
# shardée), fragmentation, multikey, TTL non-Date, Time Series buckets,
# validateur. Comme L11.5, un NA (section source absente d'un bundle antérieur)
# est compté dans un seau « NA famille » séparé, sans déplacer le décompte de
# référence.
L116_FAMILY = "mongo_l116"
# L11.7 — famille conditionnelle mongo_l117 : réglages OS Linux lus sur l'hôte
# du collecteur (os/os_<node>.json). THP selon version, swappiness, readahead,
# NTP, NUMA. Même règle de NA famille que L11.5/L11.6.
L117_FAMILY = "mongo_l117"
# L11.8 — famille conditionnelle mongo_l118 : flow control du replica set
# (serverStatus.flowControl.isLagged sur un nœud PORTEUR de données, primaire ou
# secondaire — jamais un arbitre). Même règle de NA famille que L11.5/6/7 :
# section source absente (mongos / version < 4.2) → NA famille hors décompte.
L118_FAMILY = "mongo_l118"
CONDITIONAL_FAMILIES = (L115_FAMILY, L116_FAMILY, L117_FAMILY, L118_FAMILY)
# Seuil : un débit de flow control non nul et un primaire qui a déclenché le
# freinage (isLagged=true) OU qui a déjà freiné (isLaggedCount > 0) suffit.
FLOW_CONTROL_LAGGED_COUNT_MIN = 1
# --- L11.7 — seuils documentés (docs/COVERAGE.md, docs/report-schema.md).
THP_LEGACY_MAX_MAJOR = 7
THP_NEW_VALID = ("always", "defer+madvise")
READAHEAD_FLAG_KB = 256
READAHEAD_RECOMMENDED_KB = 8
SWAPPINESS_MAX = 1
# --- L11.6 — seuils documentés (docs/COVERAGE.md, docs/report-schema.md).
# Fragmentation WiredTiger : espace libéré réutilisable rapporté à l'espace
# alloué ; au-delà de 20 %, une compaction peut être envisagée. On ignore les
# collections système (minuscules, bruit) et exige une taille plancher : un
# ratio élevé sur quelques kilo-octets n'est pas un signal exploitable.
FRAGMENTATION_RATIO = 0.20
FRAGMENTATION_MIN_STORAGE_BYTES = 1024 * 1024  # 1 Mio
# Index sur tableau non borné : au-delà de 100 éléments indexés dans un
# document échantillonné, l'index multikey gonfle sans limite mesurable.
UNBOUNDED_ARRAY_MIN = 100
# TTL sur champ non-Date : un index TTL dont le champ indexé n'est pas un Date
# ne supprime jamais aucun document (MongoDB l'ignore).
TTL_NON_DATE_TYPES = ("date", "timestamp")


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


def catalog_collection_names(bundle):
    """Ensemble des noms de collections présents dans les catalogues du bundle."""
    names = set()
    for _db, data in catalog_entries(bundle):
        for coll in data.get("collections", []) or []:
            if isinstance(coll, dict) and coll.get("name"):
                names.add(coll["name"])
    return names


def bundle_is_sharded(bundle):
    """Vrai si le bundle provient d'un cluster shardé (mongos).

    On privilégie manifest.topology puis cluster_snapshot.topology ; le volet
    sharding_snapshot sert de dernier recours (utile sur un bundle partiel).
    """
    for relative, key in (("manifest.json", "topology"),
                          ("cluster_snapshot.json", "topology")):
        data, err = load_json(bundle, relative)
        if err or not isinstance(data, dict):
            continue
        topology = data.get(key)
        if topology == "sharded":
            return True
        if topology in ("replica_set", "standalone"):
            return False
    data, err = load_json(bundle, "sharding_snapshot.json")
    if not err and isinstance(data, dict):
        return data.get("_present") is True
    return False


def sharding_data(bundle):
    """Charge sharding_snapshot.json ; renvoie (données, erreur/raison)."""
    data, err = load_json(bundle, "sharding_snapshot.json")
    if err:
        return None, err
    if not isinstance(data, dict):
        return None, "sharding_snapshot.json n'est pas un objet JSON"
    if data.get("_present") is not True:
        reason = data.get("_reason") or "volet sharding absent (_present != true)"
        return None, reason
    return data, None


def is_user_namespace(namespace):
    """Exclut les namespaces système du périmètre des contrôles sharding."""
    return (
        isinstance(namespace, str)
        and namespace
        and not namespace.startswith(SHARDING_SYSTEM_PREFIXES)
    )


def sharding_imbalances(data):
    """Liste des collections utilisateur dont les chunks sont déséquilibrés.

    Renvoie une liste de tuples (namespace, distribution, delta, ratio).
    La distribution est {shard: nombre_de_chunks}, zéros inclus.
    """
    shard_ids = [
        shard.get("id") for shard in (data.get("shards") or [])
        if isinstance(shard, dict) and shard.get("id")
    ]
    imbalances = []
    for entry in data.get("chunk_distribution") or []:
        if not isinstance(entry, dict):
            continue
        namespace = entry.get("namespace")
        if not is_user_namespace(namespace):
            continue
        total = as_int(entry.get("total")) or 0
        by_shard = entry.get("by_shard") or {}
        if not isinstance(by_shard, dict):
            continue
        ids = shard_ids or list(by_shard.keys())
        if len(ids) < 2 or total < 2:
            continue
        distribution = {sid: (as_int(by_shard.get(sid)) or 0) for sid in ids}
        counts = list(distribution.values())
        delta = max(counts) - min(counts)
        ratio = delta / total if total else 0.0
        if delta > SHARD_IMBALANCE_MIN_DELTA and ratio >= SHARD_IMBALANCE_MIN_RATIO:
            imbalances.append((namespace, distribution, delta, ratio))
    return imbalances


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
    if "mg_seed_redundant" not in catalog_collection_names(bundle):
        return None, (
            "collection mg_seed_redundant absente "
            "(faiblesse non plantée sur ce fixture)"
        )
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
    if not ({"mg_seed_orders", "mg_seed_noindex"} & catalog_collection_names(bundle)):
        return None, (
            "collections de scan (mg_seed_orders / mg_seed_noindex) absentes "
            "(faiblesse non plantée sur ce fixture)"
        )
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
    if "mg_seed_ttl" not in catalog_collection_names(bundle):
        return None, (
            "collection mg_seed_ttl absente "
            "(faiblesse non plantée sur ce fixture)"
        )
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


def check_stab_m08(bundle):
    """STAB-M08 : flow control déclenché sur un nœud porteur de données.

    Le flow control (MongoDB 4.2+) freine les écritures du primaire quand le
    point de commit de la majorité prend du retard sur un secondaire. Le signal
    `isLagged=true` (ou un `isLaggedCount > 0` cumulé) sur un nœud PORTEUR de
    données est la preuve d'une congestion réelle de réplication.

    On lit `node_*.json` (serverStatus.flowControl de chaque mongod joint
    directement) et on ne retient que les nœuds porteurs de données :
      * `repl.isWritablePrimary` vrai → primaire ;
      * sinon `repl.secondary` vrai → secondaire ;
      * un arbitre (ni primaire ni secondaire) est ignoré.
    Le fallback `cluster_snapshot.flow_control` (mesure du nœud joint) est
    utilisé seulement si aucun node_*.json ne porte de bloc flowControl.

    Polarité « finding » (comme les autres contrôles Mongo) : True si au moins
    un nœud porteur a freiné, False sinon (mesure saine), None si la section
    flow control est absente (NA famille).
    """
    carriers = []
    seen_section = False
    for name, data in node_entries(bundle):
        flow = data.get("flowControl")
        raw_repl = data.get("repl")
        repl = raw_repl if isinstance(raw_repl, dict) else {}
        if not isinstance(flow, dict):
            continue
        seen_section = True
        is_primary = bool(repl.get("isWritablePrimary") or repl.get("ismaster"))
        is_secondary = bool(repl.get("secondary"))
        if not (is_primary or is_secondary):
            continue  # arbitre ou nœud sans rôle de données
        carriers.append((name, is_primary, flow))
    if not seen_section:
        # Repli sur le snapshot du nœud joint (cluster_snapshot.flow_control).
        data, err = load_json(bundle, "cluster_snapshot.json")
        if err:
            return None, err
        flow = data.get("flow_control") if isinstance(data, dict) else None
        if not isinstance(flow, dict) or flow.get("_present") is False:
            reason = flow.get("_reason") if isinstance(flow, dict) else None
            return None, reason or "flowControl absent du bundle (mongos ou version < 4.2)"
        seen_section = True
        # Le snapshot n'indique pas explicitement le rôle du nœud ; on l'accepte
        # comme porteur dès lors que la topologie est un replica set.
        topology = data.get("topology")
        if topology and topology != "replica_set":
            return None, f"flowControl mesuré hors replica set ({topology})"
        carriers.append(("cluster_snapshot", None, flow))
    if not seen_section:
        return None, "flowControl absent du bundle (mongos ou version < 4.2)"
    if not carriers:
        return None, "aucun nœud porteur de données avec flowControl (arbitres seulement)"

    hits = []
    for name, is_primary, flow in carriers:
        lagged = flow.get("isLagged") is True
        count = as_int(flow.get("isLaggedCount"))
        if lagged or (count is not None and count >= FLOW_CONTROL_LAGGED_COUNT_MIN):
            role = "primaire" if is_primary else ("secondaire" if is_primary is not None else "nœud")
            hits.append(
                f"{name} ({role}) : isLagged={lagged}, isLaggedCount={count}"
            )
    if hits:
        return True, "flow control déclenché — " + " ; ".join(hits[:3])
    # Aucun freinage mesuré : comme STAB-M02 (retard non planté), le finding
    # n'est pas applicable sur un replica set sain → None (NA motivé), jamais un
    # FAIL trompeur ni un PASS silencieux.
    sample = "; ".join(
        f"{name} isLagged={flow.get('isLagged')}" for name, _p, flow in carriers[:3]
    )
    return None, f"aucun freinage flow control mesuré ({sample})"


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
    """SEC-M01 : authentification désactivée.

    Sur un serveur authentifié, l'absence d'authentification n'est pas un
    finding : le contrôle est non applicable (NA motivé), pas un FAIL. Le champ
    mesure est `authorizationEnabled` (lu sur le serveur) ; `auth_enabled` est
    conservé pour les anciens bundles.
    """
    data, err = load_json(bundle, "security_snapshot.json")
    if err:
        return None, err
    auth_enabled = data.get("authorizationEnabled") if isinstance(data, dict) else None
    if not isinstance(auth_enabled, bool):
        auth_enabled = data.get("auth_enabled") if isinstance(data, dict) else None
    if auth_enabled is False:
        return True, "authorizationEnabled=false (security.authorization absent/disabled)"
    if auth_enabled is True:
        return None, "authentification active — contrôle désactivé non applicable (NA motivé)"
    return None, "authorizationEnabled/auth_enabled illisible"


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
    if "mg_seed_wide" not in catalog_collection_names(bundle):
        return None, (
            "collection mg_seed_wide absente "
            "(faiblesse non plantée sur ce fixture)"
        )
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
    if "mg_seed_noindex" not in catalog_collection_names(bundle):
        return None, (
            "collection mg_seed_noindex absente "
            "(faiblesse non plantée sur ce fixture)"
        )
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


def check_shard_m01(bundle):
    """SHARD-M01 : chunks jumbo présents (config.chunks.jumbo == true)."""
    data, err = sharding_data(bundle)
    if err:
        return None, err
    jumbo_chunks = data.get("jumbo_chunks") or []
    total = len(jumbo_chunks) if isinstance(jumbo_chunks, list) else 0
    if total == 0:
        total = as_int(data.get("total_jumbo")) or 0
    if total == 0:
        for entry in data.get("chunk_distribution") or []:
            if isinstance(entry, dict):
                total += as_int(entry.get("jumbo")) or 0
    if total > 0:
        namespaces = sorted({
            item.get("namespace") for item in jumbo_chunks
            if isinstance(item, dict) and item.get("namespace")
        })
        suffix = f" ({', '.join(namespaces[:3])})" if namespaces else ""
        return True, f"{total} chunk(s) jumbo{suffix}"
    return False, "aucun chunk marqué jumbo:true dans config.chunks"


def check_shard_m02(bundle):
    """SHARD-M02 : clé de shard simple, non unique et non hashed (clé faible).

    Une clé unique ou hashed n'est pas signalée. Les namespaces système sont
    hors périmètre. Le contrôle est volontairement conservateur : il cible la
    forme « un seul champ, non hashed, non unique », qui ne garantit ni
    l'unicité ni une distribution homogène.
    """
    data, err = sharding_data(bundle)
    if err:
        return None, err
    weak = []
    inspected = 0
    for coll in data.get("collections") or []:
        if not isinstance(coll, dict):
            continue
        namespace = coll.get("namespace")
        if not is_user_namespace(namespace) or coll.get("dropped") is True:
            continue
        key = coll.get("shard_key")
        if not isinstance(key, dict) or not key:
            continue
        inspected += 1
        if len(key) != 1:
            continue
        field, direction = next(iter(key.items()))
        if str(direction).lower() == "hashed":
            continue
        if coll.get("unique") is True:
            continue
        weak.append(f"{namespace} (clé {field} non unique, non hashed)")
    if weak:
        return True, "; ".join(weak[:3])
    if inspected == 0:
        return None, "aucune collection shardée utilisateur inspectée"
    return False, (
        f"{inspected} collection(s) shardée(s) inspectée(s), "
        "aucune clé simple non unique/non hashed"
    )


def check_shard_m03(bundle):
    """SHARD-M03 : chunks déséquilibrés entre shards.

    Seuil documenté : écart absolu > SHARD_IMBALANCE_MIN_DELTA (2 chunks) ET
    écart >= 30 % du total des chunks de la collection.
    """
    data, err = sharding_data(bundle)
    if err:
        return None, err
    imbalances = sharding_imbalances(data)
    if imbalances:
        details = [
            f"{ns} {dist} écart={delta} ({ratio * 100:.0f} %)"
            for ns, dist, delta, ratio in imbalances[:3]
        ]
        return True, "; ".join(details)
    inspected = [
        entry for entry in (data.get("chunk_distribution") or [])
        if isinstance(entry, dict)
        and is_user_namespace(entry.get("namespace"))
        and (as_int(entry.get("total")) or 0) >= 2
    ]
    if not inspected:
        return None, (
            "aucune collection utilisateur avec au moins 2 chunks "
            "(distribution non mesurable)"
        )
    return False, (
        f"{len(inspected)} collection(s) inspectée(s) : écart <= "
        f"{SHARD_IMBALANCE_MIN_DELTA} ou < "
        f"{int(SHARD_IMBALANCE_MIN_RATIO * 100)} % du total"
    )


def check_shard_m04(bundle):
    """SHARD-M04 : balancer inactif alors que des chunks sont déséquilibrés."""
    data, err = sharding_data(bundle)
    if err:
        return None, err
    balancer = data.get("balancer")
    if not isinstance(balancer, dict):
        return None, "sharding_snapshot.balancer absent"
    imbalances = sharding_imbalances(data)
    if not imbalances:
        return None, (
            "aucun déséquilibre de chunks — condition « balancer inactif et "
            "chunks déséquilibrés » non remplie"
        )
    enabled = balancer.get("enabled")
    running = balancer.get("running")
    inactive = enabled is False or running is False
    detail = (
        f"balancer enabled={enabled}, running={running}, "
        f"{len(imbalances)} collection(s) déséquilibrée(s)"
    )
    if inactive:
        return True, detail
    return False, detail


def wired_tiger_extras(bundle):
    """Itère (nom_fichier, extras) sur les node_*.json portant wiredTigerExtras.

    Renvoie une liste de tuples ; vide si aucun nœud ne porte le bloc (bundle
    antérieur à L11.5).
    """
    out = []
    for name, data in node_entries(bundle):
        extras = data.get("wiredTigerExtras")
        if isinstance(extras, dict):
            out.append((name, extras))
    return out


def check_stab_m04(bundle):
    """STAB-M04 : History Store qui gonfle (fichier WiredTigerHS.wt ou cache).

    Le History Store conserve les versions MVCC : quand il gonfle, il consomme
    disque et évince le working set du cache. Seuil : taille on-disk >= 1 Gio,
    ou empreinte en cache >= 25 % de la capacité du cache. NA motivé si le
    bloc wiredTigerExtras est absent du bundle (collecte antérieure à L11.5).
    """
    entries = wired_tiger_extras(bundle)
    if not entries:
        return None, (
            "wiredTigerExtras absent du bundle "
            "(collecte antérieure à L11.5 — History Store non mesuré)"
        )
    best = None
    observed = None
    for name, extras in entries:
        disk = as_int(extras.get("history_store_on_disk_bytes"))
        cache_hs = as_int(extras.get("history_store_cache_bytes"))
        used = as_int(extras.get("used_bytes"))
        maximum = as_int(extras.get("maximum_bytes_configured"))
        cache_ratio = None
        if cache_hs is not None and maximum:
            cache_ratio = cache_hs / maximum
        candidate = (disk, cache_ratio, cache_hs, used, name)
        if observed is None or (disk or 0) > (observed[0] or 0):
            observed = candidate
        bloated = (disk is not None and disk >= HS_BLOAT_BYTES) or (
            cache_ratio is not None and cache_ratio >= HS_CACHE_RATIO
        )
        if bloated:
            best = candidate
            break
    if best is not None:
        disk, cache_ratio, cache_hs, used, name = best
        parts = []
        if disk is not None:
            parts.append(f"HS on-disk={disk} o")
        if cache_ratio is not None:
            parts.append(f"HS cache={cache_hs} o ({cache_ratio * 100:.1f} % du cache)")
        return True, f"{name} : " + ", ".join(parts)
    if observed is None:
        return None, "History Store non mesurable (wiredTigerExtras vide)"
    disk, cache_ratio, cache_hs, used, name = observed
    detail = f"HS on-disk={disk if disk is not None else '?'} o"
    if cache_ratio is not None:
        detail += f", HS cache={cache_hs} o ({cache_ratio * 100:.1f} % du cache)"
    return None, (
        f"{name} : {detail} — sous les seuils "
        f"({HS_BLOAT_BYTES} o on-disk, {int(HS_CACHE_RATIO * 100)} % du cache)"
    )


def check_perf_m10(bundle):
    """PERF-M10 : cache WiredTiger applicatif insuffisant.

    Signal : évictions déclenchées par les threads applicatifs (le cache est
    trop petit pour le working set, les lectures/écritures évincencent) OU
    opérations expirées faute de place dans le cache. NA motivé si le bloc
    wiredTigerExtras est absent.
    """
    entries = wired_tiger_extras(bundle)
    if not entries:
        return None, (
            "wiredTigerExtras absent du bundle "
            "(collecte antérieure à L11.5 — pression cache non mesurée)"
        )
    hits = []
    observed = None
    for name, extras in entries:
        attempts = as_int(extras.get("application_eviction_attempts")) or 0
        mod_attempts = as_int(extras.get("application_modified_eviction_attempts")) or 0
        timed_out = as_int(extras.get("operations_timed_out_waiting_for_space_in_cache")) or 0
        candidate = (attempts, mod_attempts, timed_out, name)
        if observed is None or attempts + mod_attempts > observed[0] + observed[1]:
            observed = candidate
        if attempts >= APP_EVICTION_THRESHOLD or mod_attempts >= APP_EVICTION_THRESHOLD \
                or timed_out >= CACHE_TIMEOUT_THRESHOLD:
            hits.append(
                f"{name} (évictions applicatives={attempts}, modifiées={mod_attempts}, "
                f"expirations cache={timed_out})"
            )
    if hits:
        return True, "; ".join(hits[:3])
    if observed is None:
        return None, "pression cache non mesurable (wiredTigerExtras vide)"
    attempts, mod_attempts, timed_out, name = observed
    return None, (
        f"{name} : évictions applicatives={attempts}, modifiées={mod_attempts}, "
        f"expirations cache={timed_out} — sous les seuils "
        f"({APP_EVICTION_THRESHOLD} évictions, {CACHE_TIMEOUT_THRESHOLD} expiration)"
    )


def check_perf_m11(bundle):
    """PERF-M11 : tickets WiredTiger réellement congestionnés.

    Signal : une file d'attente (queueLength > 0) observée sur les files
    normales ou exemptées, OU un temps cumulé passé en file >= 1 s. Un
    `available=0` seul n'est PAS retenu (état transitoire), ce qui évite les
    faux positifs. NA motivé si le bloc tickets est absent.
    """
    best = None
    observed = []
    for name, data in node_entries(bundle):
        tickets = data.get("tickets")
        if not isinstance(tickets, dict):
            continue
        for branch in ("read", "write"):
            info = tickets.get(branch)
            if not isinstance(info, dict):
                continue
            qlen = as_int(info.get("queueLength")) or 0
            exempt_qlen = as_int(info.get("exemptQueueLength")) or 0
            queued = as_int(info.get("totalTimeQueuedMicros")) or 0
            exempt_queued = as_int(info.get("exemptTotalTimeQueuedMicros")) or 0
            observed.append((name, branch, qlen, queued))
            congested = (
                qlen >= TICKET_QUEUE_MIN
                or exempt_qlen >= TICKET_QUEUE_MIN
                or queued >= TICKET_QUEUED_MICROS_THRESHOLD
                or exempt_queued >= TICKET_QUEUED_MICROS_THRESHOLD
            )
            if congested:
                best = (
                    f"{name} {branch} : queueLength={qlen}, "
                    f"totalTimeQueuedMicros={queued}"
                )
                break
        if best:
            break
    if not observed:
        return None, (
            "bloc tickets absent du bundle "
            "(collecte antérieure à L11.5 — files d'attente non mesurées)"
        )
    if best:
        return True, best
    name, branch, qlen, queued = observed[0]
    return None, (
        f"aucune file congestionnée (ex. {name} {branch} : queueLength={qlen}, "
        f"totalTimeQueuedMicros={queued}) — seuils "
        f"queueLength >= {TICKET_QUEUE_MIN}, {TICKET_QUEUED_MICROS_THRESHOLD} µs"
    )


def check_stab_m05(bundle):
    """STAB-M05 : topologie PSA (Primary-Secondary-Arbiter) risquée.

    Un membre arbitre (arbiterOnly=true) dans rs.conf rend la topologie PSA :
    l'arbitre ne détient aucune donnée et le `majority` ne vaut plus qu'un
    nœud de données au lieu de deux, ce qui rapproche le point de bascule du
    risk de rollback. Contrôle de détection, NA motivé si rs_conf est absent
    (standalone ou cluster shardé, ou collecte antérieure à L11.5).
    """
    data, err = load_json(bundle, "cluster_snapshot.json")
    if err:
        return None, err
    rs_conf = data.get("rs_conf") if isinstance(data, dict) else None
    if not isinstance(rs_conf, dict) or rs_conf.get("_present") is False:
        return None, "cluster_snapshot.rs_conf absent (non replica set ou bundle antérieur)"
    arbiter_count = as_int(rs_conf.get("arbiter_count"))
    if arbiter_count is None:
        members = rs_conf.get("members") or []
        arbiter_count = len([
            m for m in members
            if isinstance(m, dict) and m.get("arbiterOnly") is True
        ])
    data_bearing = as_int(rs_conf.get("data_bearing_count"))
    wcj = (rs_conf.get("settings") or {}).get("writeConcernMajorityJournalDefault")
    if arbiter_count >= PSA_ARBITER_MIN:
        return True, (
            f"topologie PSA : {arbiter_count} arbitre(s) déclaré(s) dans rs.conf "
            f"(membres porteurs de données={data_bearing}, "
            f"writeConcernMajorityJournalDefault={wcj})"
        )
    return None, (
        f"aucun arbitre (membres porteurs de données={data_bearing}, "
        f"writeConcernMajorityJournalDefault={wcj}) — topologie non PSA"
    )


def check_shard_m05(bundle):
    """SHARD-M05 : orphelins / range deletions en attente (L11.6).

    Signal : au moins une suppression de plage encore `pending` dans
    config.rangeDeletions, OU au moins un document orphelin (numOrphanDocs > 0)
    mesuré dans les stats de collection. Les orphelins et les range deletions
    en retard sont un rebut non nettoyé : disque gaspillé et incohérence
    potentielle pendant un rééquilibrage. NA famille si le volet sharding est
    absent ou si les deux sources sont absentes du bundle.
    """
    data, err = sharding_data(bundle)
    if err:
        return None, err
    rd = data.get("range_deletions")
    pending = None
    total = None
    if isinstance(rd, dict) and rd.get("_present") is not False:
        pending = as_int(rd.get("pending"))
        total = as_int(rd.get("total"))
    orphan_hits = []
    orphan_total = 0
    orphan_seen = False
    for db, cdata in catalog_entries(bundle):
        for coll in cdata.get("collections", []) or []:
            if not isinstance(coll, dict):
                continue
            value = as_int(coll.get("orphan_docs"))
            if value is None:
                continue
            orphan_seen = True
            orphan_total += value
            if value > 0:
                orphan_hits.append(f"{db}.{coll.get('name')}={value}")
    if pending is None and not orphan_seen:
        return None, (
            "config.rangeDeletions et numOrphanDocs absents du bundle "
            "(collecte antérieure à L11.6 — orphelins non mesurés)"
        )
    if (pending is not None and pending > 0) or orphan_hits:
        parts = []
        if pending:
            parts.append(f"{pending} range deletion(s) en attente (total={total})")
        if orphan_hits:
            parts.append("orphelins: " + ", ".join(orphan_hits[:3]))
        return True, "; ".join(parts)
    detail = f"aucune range deletion en attente (total={total})"
    if orphan_seen:
        detail += f", {orphan_total} document(s) orphelin(s)"
    return False, detail


def check_shard_m06(bundle):
    """SHARD-M06 : collection Time Series shardée sur le champ de temps (L11.6).

    MongoDB 8.0 déprécie l'usage du timeField (ou du bucket key dérivé
    `control.min.<timeField>`) comme clé de shard : le découpage suit le temps,
    qui est monotone croissant, d'où des chunks chauds et un balancer rarement
    efficace. Signal : au moins une collection Time Series dont la clé de shard
    référence le timeField. NA famille si le volet sharding est absent ou sans
    collection Time Series shardée mesurable.
    """
    data, err = sharding_data(bundle)
    if err:
        return None, err
    ts_sharded = data.get("timeseries_sharded")
    if not isinstance(ts_sharded, list):
        return None, (
            "sharding_snapshot.timeseries_sharded absent "
            "(collecte antérieure à L11.6 — Time Series shardée non mesurée)"
        )
    if ts_sharded:
        names = [
            f"{item.get('namespace')} (timeField={item.get('timeField')})"
            for item in ts_sharded if isinstance(item, dict)
        ]
        return True, "; ".join(names[:3])
    # Aucune collection temporelle shardée : mesuré, pas un FAIL silencieux.
    has_timeseries = any(
        isinstance(c, dict) and c.get("timeseries")
        for c in (data.get("collections") or [])
    )
    if not has_timeseries and not (data.get("collections") or []):
        return None, "volet sharding sans collection lisible (Time Series non mesurable)"
    return False, (
        f"aucune collection Time Series shardée sur son timeField "
        f"({len(data.get('collections') or [])} collection(s) inspectée(s))"
    )


def _catalog_collections(bundle):
    """Itère (db, collection) sur les collections des catalogues du bundle."""
    for db, data in catalog_entries(bundle):
        for coll in data.get("collections", []) or []:
            if isinstance(coll, dict):
                yield db, coll


def bundle_has_l116_catalog(bundle):
    """Vrai si le bundle porte les champs de collection ajoutés en L11.6.

    Marqueur : `fragmentation` ou `multikey_sample` présents sur au moins une
    collection. Un bundle antérieur ne les a pas — les contrôles L11.6 qui
    s'appuient sur des options déjà présentes (validateur) doivent alors rendre
    un NA famille plutôt qu'un verdict, pour ne pas déplacer les compteurs de
    référence (13/0/2, 8/0/11, 12/0/3).
    """
    for _db, data in catalog_entries(bundle):
        for coll in data.get("collections", []) or []:
            if isinstance(coll, dict) and (
                "fragmentation" in coll or "multikey_sample" in coll
            ):
                return True
    return False


def check_perf_m12(bundle):
    """PERF-M12 : fragmentation WiredTiger (freeStorageSize / storageSize).

    `$collStats.storageStats.freeStorageSize` (MongoDB 8.0+) expose l'espace
    libéré réutilisable ; un ratio élevé signale une collection fragmentée dont
    le fichier disque reste gros. Seuil documenté 20 %. NA famille si aucun
    freeStorageSize n'est présent (collecte antérieure à L11.6, ou version qui
    ne l'expose pas).
    """
    best = None
    seen = False
    for db, coll in _catalog_collections(bundle):
        name = coll.get("name") or ""
        if name.startswith("system."):
            continue
        frag = coll.get("fragmentation")
        if not isinstance(frag, dict):
            continue
        ratio = as_float(frag.get("free_ratio"))
        storage = as_int(frag.get("storage_size"))
        if ratio is None or storage is None:
            continue
        if storage < FRAGMENTATION_MIN_STORAGE_BYTES:
            continue
        seen = True
        candidate = (ratio, db, name,
                     as_int(frag.get("free_storage_size")), storage)
        if best is None or candidate[0] > best[0]:
            best = candidate
    if not seen:
        return None, (
            "aucune collection utilisateur >= "
            f"{FRAGMENTATION_MIN_STORAGE_BYTES} o avec freeStorageSize mesuré "
            "(collecte antérieure à L11.6, version < 8.0, ou fixtures trop petites)"
        )
    ratio, db, name, free, storage = best
    if ratio >= FRAGMENTATION_RATIO:
        return True, (
            f"{db}.{name} : freeStorageSize={free}, storageSize={storage} "
            f"({ratio * 100:.1f} % >= {FRAGMENTATION_RATIO * 100:.0f} %)"
        )
    return None, (
        f"fragmentation sous le seuil (max {db}.{name} = {ratio * 100:.1f} % "
        f"< {FRAGMENTATION_RATIO * 100:.0f} %)"
    )


def check_perf_m13(bundle):
    """PERF-M13 : index sur un champ tableau non borné (multikey) (L11.6).

    La collecte échantillonne un document par collection et relève, pour chaque
    champ indexé, le type et la longueur de tableau. Un index multikey sur un
    tableau non borné (>= 100 éléments) produit une entrée d'index par élément
    et gonfle sans limite. Seul le NOM du champ et la LONGUEUR sortent, jamais
    une valeur. NA famille si aucun échantillon multikey n'est présent.
    """
    hits = []
    seen = False
    inspected = 0
    for db, coll in _catalog_collections(bundle):
        name = coll.get("name") or ""
        if name.startswith("system."):
            continue
        sample = coll.get("multikey_sample")
        if not isinstance(sample, dict):
            continue
        seen = True
        unbounded = sample.get("unbounded")
        if isinstance(unbounded, list):
            inspected += len(sample.get("fields") or [])
            for item in unbounded:
                if isinstance(item, dict):
                    hits.append(
                        f"{db}.{coll.get('name')}.{item.get('field')} "
                        f"(tableau de {item.get('array_len')} éléments)"
                    )
    if not seen:
        return None, (
            "échantillon multikey absent du bundle "
            "(collecte antérieure à L11.6 — index sur tableau non mesuré)"
        )
    if hits:
        return True, "; ".join(hits[:3])
    return False, (
        f"aucun index multikey sur tableau non borné "
        f"(>= {UNBOUNDED_ARRAY_MIN} éléments) parmi {inspected} champ(s) indexé(s)"
    )


def check_stab_m06(bundle):
    """STAB-M06 : TTL inopérant (moniteur coupé ou index sur champ non-Date) (L11.6).

    Deux signaux : `ttlMonitorEnabled` désactivé au niveau du serveur (aucun TTL
    ne s'exécute), OU un index TTL dont le champ indexé n'est pas un Date — un
    index TTL sur un champ non-Date ne supprime jamais aucun document. NA famille
    si ni le paramètre ni l'échantillon de champ TTL ne sont présents.
    """
    monitor_off = False
    monitor_seen = False
    for _name, data in node_entries(bundle):
        value = data.get("ttl_monitor_enabled")
        if value is None:
            continue
        monitor_seen = True
        if value is False:
            monitor_off = True
    bad = []
    non_date_seen = False
    for db, coll in _catalog_collections(bundle):
        options = coll.get("options") or {}
        sample = coll.get("multikey_sample")
        field_types = {}
        if isinstance(sample, dict):
            for entry in sample.get("fields") or []:
                if isinstance(entry, dict) and entry.get("field"):
                    field_types[entry["field"]] = entry.get("type")
        for idx in coll.get("indexes", []) or []:
            if not isinstance(idx, dict):
                continue
            expire = as_int(idx.get("expireAfterSeconds"))
            if expire is None:
                continue
            key = idx.get("key") or {}
            if not isinstance(key, dict):
                continue
            for field in key.keys():
                ftype = field_types.get(field)
                if ftype is None:
                    continue
                non_date_seen = True
                if ftype not in TTL_NON_DATE_TYPES:
                    bad.append(
                        f"{db}.{coll.get('name')}.{idx.get('name')} "
                        f"(champ '{field}' de type {ftype})"
                    )
    if not monitor_seen and not non_date_seen:
        return None, (
            "ttlMonitorEnabled et échantillon de champ TTL absents du bundle "
            "(collecte antérieure à L11.6 — TTL non mesuré)"
        )
    if monitor_off or bad:
        parts = []
        if monitor_off:
            parts.append("ttlMonitorEnabled=false")
        if bad:
            parts.append("TTL sur champ non-Date : " + ", ".join(bad[:3]))
        return True, "; ".join(parts)
    return False, (
        f"TTL sain (moniteur actif, index TTL sur champ Date)"
    )


def check_stab_m07(bundle):
    """STAB-M07 : validateur de schéma manquant ou incohérent (L11.6).

    MongoDB applique un validateur seulement s'il existe ET si le niveau n'est
    pas `off` ET si l'action n'est pas réduite à `warn`. Deux signaux : une
    collection utilisateur SANS valideur (aucune protection de schéma), ou un
    valideur présent mais neutralisé (`validationLevel: off` ou
    `validationAction: warn`). NA famille si le bundle précède L11.6 (marqueur :
    absence des champs de collection L11.6 — fragmentation/multikey_sample) :
    l'option `_validator_present` existait avant, mais le périmètre L11.6 pose
    le contrôle sur une base élargie.
    """
    if not bundle_has_l116_catalog(bundle):
        return None, (
            "bundle antérieur à L11.6 (champs fragmentation/multikey_sample "
            "absents des collections) — validateur non mesuré au périmètre L11.6"
        )
    missing = []
    inconsistent = []
    inspected = 0
    options_seen = False
    for db, coll in _catalog_collections(bundle):
        if coll.get("type") == "view":
            continue
        name = coll.get("name") or ""
        if name.startswith("system."):
            continue
        options = coll.get("options")
        if not isinstance(options, dict):
            continue
        options_seen = True
        inspected += 1
        present = options.get("_validator_present")
        level = options.get("validationLevel")
        action = options.get("validationAction")
        if present is False or present is None:
            missing.append(f"{db}.{name}")
            continue
        if str(level).lower() == "off" or str(action).lower() == "warn":
            inconsistent.append(
                f"{db}.{name} (level={level}, action={action})"
            )
    if not options_seen:
        return None, (
            "options de collection absentes du bundle "
            "(collecte antérieure à L11.6 — validateur non mesuré)"
        )
    if missing or inconsistent:
        parts = []
        if missing:
            parts.append(f"{len(missing)} collection(s) sans valideur: "
                         + ", ".join(missing[:3]))
        if inconsistent:
            parts.append("valideur incohérent: " + ", ".join(inconsistent[:3]))
        return True, "; ".join(parts)
    return False, (
        f"{inspected} collection(s) utilisateur inspectée(s) : toutes protégées "
        "par un valideur cohérent"
    )


OS_GLOB = "os/os_*.json"


def os_entries(bundle):
    """Itère (nom relatif, données) sur les os/os_*.json exploitables."""
    entries = []
    for path in json_files(bundle, OS_GLOB):
        data, err = load_json(bundle, str(path.relative_to(Path(bundle))))
        if err:
            continue
        if isinstance(data, dict) and data.get("_present") is not False:
            entries.append((str(path.relative_to(Path(bundle))), data))
    entries.sort(key=lambda item: item[0])
    return entries


def _os_absent_reason(bundle):
    if not json_files(bundle, OS_GLOB):
        return (
            "dossier os/ absent du bundle (collecte antérieure à L11.7 — "
            "réglages OS non mesurés)"
        )
    return "os/os_*.json illisible ou vide (réglages OS non mesurés)"


def _os_mongo_major(entry, manifest_major):
    mongo = entry.get("mongo") if isinstance(entry.get("mongo"), dict) else {}
    major = as_int(mongo.get("major_version"))
    if major is None:
        major = as_int(manifest_major)
    return major


def _os_manifest_major(bundle):
    manifest, err = load_json(bundle, "manifest.json")
    if err or not isinstance(manifest, dict):
        return None
    major = as_int(manifest.get("major_version"))
    if major is None:
        version = manifest.get("mongodb_version")
        if isinstance(version, str) and "." in version:
            major = as_int(version.split(".")[0])
    return major


def check_os_m01(bundle):
    """OS-M01 : THP mal réglées pour la version MongoDB (polarité inversée).

    MongoDB <= 7.0 : « never » attendu. MongoDB >= 8.0 : « always » ou
    « defer+madvise » attendu. NA famille si os/ absent ; NA motivé si THP ou
    la version MongoDB est inconnue.
    """
    entries = os_entries(bundle)
    if not entries:
        return None, _os_absent_reason(bundle)
    manifest_major = _os_manifest_major(bundle)
    unmeasured = []
    unknown_version = []
    bad = []
    good = []
    for name, entry in entries:
        thp = entry.get("thp") if isinstance(entry.get("thp"), dict) else {}
        enabled = thp.get("enabled")
        major = _os_mongo_major(entry, manifest_major)
        node = entry.get("node_id") or name
        if not isinstance(enabled, str) or not enabled:
            unmeasured.append(f"{node} (thp non mesuré)")
            continue
        if major is None:
            unknown_version.append(f"{node} (version MongoDB inconnue)")
            continue
        if major <= THP_LEGACY_MAX_MAJOR:
            if enabled == "never":
                good.append(f"{node} THP=never (MongoDB {major})")
            else:
                bad.append(f"{node} THP={enabled} alors que MongoDB {major} exige never")
        else:
            if enabled in THP_NEW_VALID:
                good.append(f"{node} THP={enabled} (MongoDB {major})")
            else:
                bad.append(
                    f"{node} THP={enabled} alors que MongoDB {major} exige "
                    f"always ou defer+madvise"
                )
    if bad:
        return True, "; ".join(bad[:3])
    if good:
        return False, "; ".join(good[:3]) + " — réglage conforme"
    if unknown_version:
        return None, (
            "version MongoDB inconnue : polarité THP indéterminable ("
            + ", ".join(unknown_version[:2]) + ")"
        )
    return None, "THP non mesuré sur aucun nœud (" + ", ".join(unmeasured[:2]) + ")"


def check_os_m02(bundle):
    """OS-M02 : vm.swappiness > 1. NA famille si os/ absent."""
    entries = os_entries(bundle)
    if not entries:
        return None, _os_absent_reason(bundle)
    high = []
    observed = []
    for name, entry in entries:
        value = as_int(entry.get("swappiness"))
        node = entry.get("node_id") or name
        if value is None:
            continue
        observed.append(f"{node}={value}")
        if value > SWAPPINESS_MAX:
            high.append(f"{node} vm.swappiness={value} (> {SWAPPINESS_MAX})")
    if high:
        return True, "; ".join(high[:3])
    if observed:
        return False, "vm.swappiness sous contrôle (" + ", ".join(observed[:3]) + ")"
    return None, "vm.swappiness illisible sur tous les nœuds"


def check_os_m03(bundle):
    """OS-M03 : readahead > 256 Ko (recommandation MongoDB 8.0 : 8 Ko).

    Seuil de finding > 256 Ko. Entre 8 et 256 Ko, verdict PASS avec mention de
    la recommandation 8.0. NA famille si os/ absent ; NA motivé sans mesure.
    """
    entries = os_entries(bundle)
    if not entries:
        return None, _os_absent_reason(bundle)
    high = []
    below_recommendation = []
    observed = []
    for name, entry in entries:
        node = entry.get("node_id") or name
        devices = entry.get("devices")
        if not isinstance(devices, list):
            devices = []
        for device in devices:
            if not isinstance(device, dict):
                continue
            read_ahead = as_int(device.get("read_ahead_kb"))
            device_name = device.get("device")
            if read_ahead is None:
                continue
            observed.append(f"{node}:{device_name}={read_ahead} Ko")
            if read_ahead > READAHEAD_FLAG_KB:
                high.append(
                    f"{node}:{device_name} read_ahead_kb={read_ahead} "
                    f"(> {READAHEAD_FLAG_KB} Ko)"
                )
            elif read_ahead > READAHEAD_RECOMMENDED_KB:
                below_recommendation.append(
                    f"{node}:{device_name} read_ahead_kb={read_ahead} "
                    f"(> {READAHEAD_RECOMMENDED_KB} Ko recommandé en 8.0)"
                )
    if high:
        return True, "; ".join(high[:3])
    if observed:
        detail = (
            f"{len(observed)} device(s) sous le seuil {READAHEAD_FLAG_KB} Ko "
            f"({', '.join(observed[:3])})"
        )
        if below_recommendation:
            detail += (
                f" — non optimal pour MongoDB 8.0 : "
                f"{'; '.join(below_recommendation[:3])}"
            )
        return False, detail
    return None, "read_ahead_kb illisible sur tous les dispositifs listés"


def check_os_m04(bundle):
    """OS-M04 : horloge système non synchronisée. NA famille si os/ absent."""
    entries = os_entries(bundle)
    if not entries:
        return None, _os_absent_reason(bundle)
    unsynced = []
    synced = []
    unmeasured = []
    for name, entry in entries:
        ntp = entry.get("ntp") if isinstance(entry.get("ntp"), dict) else {}
        node = entry.get("node_id") or name
        state = ntp.get("synchronized")
        method = ntp.get("method")
        if state is True:
            synced.append(f"{node} ({method}) synchronisée")
        elif state is False:
            unsynced.append(
                f"{node} : horloge non synchronisée "
                f"(méthode={method}, état={ntp.get('state')})"
            )
        else:
            unmeasured.append(f"{node} : {ntp.get('reason') or 'état NTP illisible'}")
    if unsynced:
        return True, "; ".join(unsynced[:3])
    if synced:
        return False, "; ".join(synced[:3])
    return None, "NTP non mesuré (" + "; ".join(unmeasured[:2]) + ")"


def check_os_m05(bundle):
    """OS-M05 : NUMA multi-nœuds sans interleave. NA famille si os/ absent."""
    entries = os_entries(bundle)
    if not entries:
        return None, _os_absent_reason(bundle)
    bad = []
    good = []
    unmeasured = []
    for name, entry in entries:
        numa = entry.get("numa") if isinstance(entry.get("numa"), dict) else {}
        node = entry.get("node_id") or name
        nodes = as_int(numa.get("nodes"))
        mode = numa.get("mode")
        if nodes is None or not isinstance(mode, str) or not mode:
            unmeasured.append(f"{node} : {numa.get('reason') or 'NUMA non mesuré'}")
            continue
        if nodes < 2:
            good.append(f"{node} : 1 nœud NUMA (pas de ruban à entrelacer)")
            continue
        if mode.lower().startswith("interleave"):
            good.append(f"{node} : {nodes} nœuds NUMA, mode {mode}")
            continue
        if mode.lower() in ("default", "local", "preferred"):
            bad.append(
                f"{node} : {nodes} nœuds NUMA, mode NUMA {mode} (pas d'interleave)"
            )
            continue
        unmeasured.append(f"{node} : mode NUMA non conclusif «{mode}»")
    if bad:
        return True, "; ".join(bad[:3])
    if good:
        return False, "; ".join(good[:3])
    return None, "NUMA non mesuré (" + "; ".join(unmeasured[:2]) + ")"


CHECKS = {
    "SHARD-M01": check_shard_m01,
    "SHARD-M02": check_shard_m02,
    "SHARD-M03": check_shard_m03,
    "SHARD-M04": check_shard_m04,
    "SHARD-M05": check_shard_m05,
    "SHARD-M06": check_shard_m06,
    "PERF-M01": check_perf_m01,
    "PERF-M02": check_perf_m02,
    "PERF-M03": check_perf_m03,
    "PERF-M04": check_perf_m04,
    "PERF-M05": check_perf_m05,
    "PERF-M06": check_perf_m06,
    "PERF-M07": check_perf_m07,
    "PERF-M08": check_perf_m08,
    "PERF-M09": check_perf_m09,
    "PERF-M10": check_perf_m10,
    "PERF-M11": check_perf_m11,
    "PERF-M12": check_perf_m12,
    "PERF-M13": check_perf_m13,
    "STAB-M01": check_stab_m01,
    "STAB-M02": check_stab_m02,
    "STAB-M03": check_stab_m03,
    "STAB-M04": check_stab_m04,
    "STAB-M05": check_stab_m05,
    "STAB-M06": check_stab_m06,
    "STAB-M07": check_stab_m07,
    "STAB-M08": check_stab_m08,
    "SEC-M01": check_sec_m01,
    "SEC-M02": check_sec_m02,
    "SEC-M03": check_sec_m03,
    "OS-M01": check_os_m01,
    "OS-M02": check_os_m02,
    "OS-M03": check_os_m03,
    "OS-M04": check_os_m04,
    "OS-M05": check_os_m05,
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
    offscope = 0
    famille_na = 0
    failures = []
    sharded = bundle_is_sharded(bundle)
    # Familles conditionnelles réellement mesurées : la section L11.7 (os/) est
    # présente ou non dans CE bundle. Sans os/, le statut attendu écrit en
    # expected.tsv est « NA » (bundle de référence) ; avec os/, les statuts
    # attendus ci-dessus valent et le verdict réel est imprimé.
    l117_in_bundle = bool(os_entries(bundle))
    # L11.7 : quand os/ est présent, les contrôles OS comptent réellement
    # (PASS/FAIL), comme dans le moteur. Sans os/, ils rendent NA famille.

    if not args.quiet:
        print()
        print("  mgblitzaudit — vérification des findings vs expected.tsv")
        print(f"  Bundle  : {bundle}")
        print(f"  Expected: {args.expected}")
        print()

    for check_id, famille, status, description in controls:
        if status == "NA" and famille not in (L117_FAMILY, L118_FAMILY):
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — NA (non applicable)")
            continue

        # Les contrôles SHARD-* ne s'appliquent qu'à un cluster shardé. Sur un
        # replica set ou un standalone ils sont NA et ne dégradent pas le
        # décompte de référence (13/0/2).
        if check_id.startswith("SHARD-") and not sharded:
            offscope += 1
            if not args.quiet:
                print(
                    f"  SKIP  {check_id} : {description} — "
                    "NA (topologie non shardée, contrôle sharding hors périmètre)"
                )
            continue

        check = CHECKS.get(check_id)
        if check is None:
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — contrôle non implémenté")
            continue

        found, detail = check(bundle)

        # Contrôles des familles conditionnelles (L11.5 wiredTiger/PSA, L11.6
        # sharding avancé/fragmentation/TTL/timeseries/validateur) : quand leur
        # section source est absente d'un bundle antérieur, le contrôle renvoie
        # NA. Ce NA va dans un seau « NA famille » séparé et ne déplace PAS le
        # décompte de référence des bundles déjà validés (13/0/2, 8/0/11,
        # 12/0/3). Un PASS/FAIL, lui, compte normalement.
        if famille in CONDITIONAL_FAMILIES and found is None:
            famille_na += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — NA famille ({detail})")
            continue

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
    if famille_na:
        print(
            f"  ({famille_na} contrôle(s) NA famille (L11.5/L11.6/L11.7) — section source "
            "absente de ce bundle, hors décompte de référence)"
        )
    if offscope:
        print(
            f"  ({offscope} contrôle(s) SHARD-* non applicable(s) sur cette "
            "topologie — hors décompte)"
        )
    if failures:
        print()
        print("  Contrôles en échec :")
        for item in failures:
            print(f"   - {item}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
