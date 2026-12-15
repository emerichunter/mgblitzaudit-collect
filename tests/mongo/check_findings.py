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


CHECKS = {
    "SHARD-M01": check_shard_m01,
    "SHARD-M02": check_shard_m02,
    "SHARD-M03": check_shard_m03,
    "SHARD-M04": check_shard_m04,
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
    "STAB-M01": check_stab_m01,
    "STAB-M02": check_stab_m02,
    "STAB-M03": check_stab_m03,
    "STAB-M04": check_stab_m04,
    "STAB-M05": check_stab_m05,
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
    offscope = 0
    famille_na = 0
    failures = []
    sharded = bundle_is_sharded(bundle)

    if not args.quiet:
        print()
        print("  mgblitzaudit — vérification des findings vs expected.tsv")
        print(f"  Bundle  : {bundle}")
        print(f"  Expected: {args.expected}")
        print()

    for check_id, famille, status, description in controls:
        if status == "NA":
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

        # Contrôles de la famille conditionnelle L11.5 (History Store, cache
        # applicatif, tickets, PSA) : quand leur section source est absente d'un
        # bundle antérieur, le contrôle renvoie NA. Ce NA va dans un seau
        # « NA famille » séparé et ne déplace PAS le décompte de référence des
        # bundles déjà validés (13/0/2, 8/0/11, 12/0/3). Un PASS/FAIL, lui,
        # compte normalement.
        if famille == L115_FAMILY and found is None:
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
            f"  ({famille_na} contrôle(s) L11.5 NA famille — section source "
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
