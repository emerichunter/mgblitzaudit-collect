# Guide de collecte — mgblitzaudit (MongoDB)
# Guide d'audit MongoDB zéro-connaissance

**Marque : Audit Sec / Emeric Hunter** — `emeric@db-insider.com`

---

## 1. Ce qui quitte votre serveur / ce qui n'en sort PAS

| Ce qui **quitte** votre serveur | Ce qui **ne quitte JAMAIS** votre serveur |
|---|---|
| Métriques moteur agrégées (taille du cache WiredTiger, tickets, connexions) | Données applicatives (aucun `find()`, aucune lecture de collection) |
| Topologie (noms de nœuds `host:port`, rôles primary/secondary) | Mots de passe ou hashes de mots de passe |
| Statistiques de collections (taille, nombre de documents, taille d'index) | Tokens, clés de chiffrement, chaînes de connexion avec credentials |
| Structure des index (clés, options) | Littéraux de requêtes (normalisés → `?` si profiler actif) |
| **TYPE** de mécanisme d'authentification (`SCRAM-SHA-256`, `X509`, etc.) | `storedKey`, `serverKey`, `salt`, `iterationCount` (jamais) |
| Droits des utilisateurs (rôles) | Valeurs des champs `enum`/`pattern` dans les validators |
| Configuration TLS et binding IP | Contenu des fichiers certificat |
| État de la réplication (lag, fenêtre d'oplog, write concern par défaut) | Logs d'application (`mongod.log` non lu par le collecteur standard) |

> **Garantie écrite.** Le bundle est vérifiable par votre RSSI : le script `mg_collect.sh` est public (MIT), la vérification `battle-test.sh` échoue explicitement si un hash apparaît.

---

## 2. Prérequis

### 2.1 Côté serveur MongoDB

**Aucune installation.** Le collecteur tourne entièrement depuis la machine de l'analyste.

**Droits requis** (rôles MongoDB intégrés recommandés) :

```javascript
// Créer l'utilisateur d'audit avec le minimum de droits
db.createUser({
  user: "auditeur",
  pwd: "MOT_DE_PASSE_AUDIT",
  roles: [
    { role: "clusterMonitor", db: "admin" },
    { role: "readAnyDatabase", db: "admin" }
  ]
})
```

> **Remarque :** `clusterMonitor` couvre `serverStatus`, `rs.status()`, `sh.status()`, `$collStats`, `$indexStats`. `readAnyDatabase` permet `listCollections`, `listIndexes`, `getUsers`.
> Si la lecture de `getCmdLineOpts` est refusée (Atlas, MongoDB géré), la section de configuration sera marquée « non mesurée » — pas « conforme ».

### 2.2 Côté analyste

- `mongosh` ≥ 2.0 dans le PATH ([téléchargement](https://www.mongodb.com/try/download/shell))
- `python3` (stdlib seule — pour le manifeste et les vérifications)
- Réseau : port MongoDB accessible depuis la machine d'analyse (27017 par défaut)

---

## 3. Lancement de la collecte

### 3.1 Standalone ou primary d'un replica set

```bash
# Sans authentification (environnement de développement)
bash mg_collect.sh --host monserveur.db.example.com --port 27017

# Avec authentification
bash mg_collect.sh \
  --host monserveur.db.example.com \
  --port 27017 \
  --user auditeur \
  --password MOT_DE_PASSE_AUDIT \
  --auth-db admin

# Via un conteneur Docker local
bash mg_collect.sh \
  --docker-container mon-mongo \
  --user auditeur \
  --password MOT_DE_PASSE_AUDIT
```

### 3.2 Cluster shardé (via mongos)

```bash
bash mg_collect.sh \
  --host mongos.example.com \
  --port 27017 \
  --user auditeur \
  --password MOT_DE_PASSE_AUDIT
```

Le collecteur détecte automatiquement la topologie via `db.hello()` : `msg == "isdbgrid"` identifie un routeur mongos et la topologie `sharded`. Il collecte alors, en plus des fichiers habituels, un fichier dédié `sharding_snapshot.json` :

- `shards` : identifiant, hôte (`rs/host:port`) et état de chaque shard ;
- `collections` : namespaces shardés, noms des champs de clé de shard, `unique`, `noBalance`, `dropped` ;
- `chunk_distribution` : nombre de chunks par shard et par collection (zéros inclus) ;
- `jumbo_chunks` / `total_jumbo` : chunks marqués `jumbo:true` (emplacement uniquement) ;
- `balancer` : `enabled`, `running`, mode, fenêtre de balancer ;
- `cluster_version` : `clusterId`, version minimale compatible et version courante ;
- `sharded_databases` : bases shardées (`config.databases`).

Le fichier est toujours écrit : sur un non-shardé il contient `{"_present": false, "_reason": "..."}`.

> **Zero-knowledge.** Les bornes `min`/`max` des chunks contiennent des valeurs réelles de la clé de shard : elles ne sont jamais exportées. Seuls les noms de namespaces/champs et des compteurs sortent.

### 3.3 Sortie attendue (gate de collecte)

```
  ==> Phase 8 — manifest.json (écriture finale)
  OK   manifest.json écrit en dernier ✓
  ==> Résumé de la collecte
  ...
  OK   Collecte terminée — exit 0, 0 WARN
```

**Gate : exit 0 ET aucune ligne `WARN`.** Si des nœuds sont inaccessibles, chaque nœud manquant produit un `WARN` explicite.

---

## 4. Vérification du bundle

```bash
# Depuis la machine d'analyse
export BCOMMON_ROOT=/chemin/vers/blitz-common
bash tests/battle-test.sh BUNDLE_DIR

# Avec dialecte forcé
bash tests/battle-test.sh BUNDLE_DIR --dialect mongo
```

**Gate : `RESULT: PASSED`**

La vérification contrôle :
- JSON strict UTF-8 sans BOM
- Manifeste présent en dernier, avec version et topologie
- Tous les fichiers listés présents à la taille annoncée
- **Aucun hash de mot de passe** (`storedKey`, `serverKey`, `salt`, `iterationCount`)
- Aucun message d'erreur mongosh là où on attend un snapshot

---

## 5. Architecture du bundle produit

```
mg_audit_MG80_20260510_143022/
  manifest.json          topologie, version, nœuds joints, inventaire
  cluster_snapshot.json  rs.status/conf, sh.status, oplog, defaultRWConcern
  sharding_snapshot.json shards, collections shardées, chunks, jumbo, balancer
                         (_present=false motivé sur un non-shardé)
  node_<host>_<port>.json  serverStatus par nœud (cache, tickets, connexions)
  security_snapshot.json   users (TYPE de hash), roles, TLS, bindIp
  catalog_db_<base>.json   collections, index, validators, $collStats
  stat_db_<base>.json      $indexStats, profiling, compteurs
  SHA256SUMS             empreintes vérifiables
```

---

## 5 bis. Contrôles sharding (SHARD-M01 à M04)

| ID | Contrôle | Seuil / règle |
|---|---|---|
| SHARD-M01 | Chunks jumbo | au moins un `config.chunks.jumbo: true` |
| SHARD-M02 | Clé de shard faible | clé à un seul champ, non `hashed`, non `unique` (namespaces système exclus) |
| SHARD-M03 | Chunks déséquilibrés | écart absolu > 2 chunks **et** >= 30 % du total de la collection |
| SHARD-M04 | Balancer inactif + déséquilibre | `enabled=false` ou `running=false` alors que SHARD-M03 est vrai |

Sur un bundle non shardé, ces quatre contrôles sont `NA` (hors périmètre) et ne
modifient pas le décompte de référence du harnais replica set (13/0/2).

---

## 6. Points d'attention par plateforme

| Plateforme | Particularité |
|---|---|
| **MongoDB Atlas** | `getCmdLineOpts` inaccessible → config TLS/bindIp marquée « non mesurée » |
| **MongoDB Enterprise** | Chiffrement au repos (`enableEncryption`) et audit log détectables |
| **Percona Server for MongoDB** | `is_percona: true` dans le manifeste ; PBM détecté si collection `admin.pbmBackups` lisible |
| **Replica set derrière un pare-feu** | Connexion directe (`directConnection=true`) requise pour chaque nœud ; ouvrir les ports de tous les membres |

---

## 7. Rapatriement

```bash
# Vérifier l'intégrité côté serveur
(cd BUNDLE_DIR && sha256sum -c SHA256SUMS)

# Compresser pour transfert
tar czf BUNDLE_DIR.tar.gz BUNDLE_DIR/
sha256sum BUNDLE_DIR.tar.gz > BUNDLE_DIR.tar.gz.sha256

# Vérifier à l'arrivée
sha256sum -c BUNDLE_DIR.tar.gz.sha256
```

**Gate de rapatriement : SHA-256 identique des deux côtés.**

---

## 8. Contact

**Emeric Hunter — Audit Sec**
📧 emeric@db-insider.com
📅 Prise de rendez-vous : [Intro DB (FR)](https://calendly.com/emerichunter/intro-db) | [Proposal (EN)](https://calendly.com/emerichunter/proposal)
