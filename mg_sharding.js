// =============================================================================
//  mgblitzaudit — mg_sharding.js
//  Volet sharding : lu depuis mongos (config.shards/collections/chunks/...).
//  Exécuté par mg_collect.sh via mongosh --quiet --norc.
//
//  Zero-knowledge : aucun document métier, aucune valeur de clé de shard.
//  Les bornes min/max des chunks (qui contiennent des valeurs réelles) ne sont
//  JAMAIS émises ; seuls les namespaces, les noms de champs de clé, les
//  compteurs par shard et les drapeaux (jumbo, unique, noBalance) sortent.
//
//  Compatibilité : MongoDB 6.0/7.0 exposent chunk.ns ; MongoDB 8.0 le remplace
//  par chunk.uuid. On résout le namespace par uuid via config.collections et on
//  retombe sur chunk.ns quand il existe.
//
//  L11.6 ajoute : rangeDeletions en retard (config.rangeDeletions),
//  autoMergerIntervalSecs (paramètre de cluster 8.0), détection Time Series sur
//  clé de shard (timeField) et setQuerySettings (8.0). Chaque bloc est lu
//  conditionnellement : une clé absente vaut null (NA motivé côté contrôle,
//  jamais un crash).
// =============================================================================

const sharding = {
  _family: "sharding_snapshot",
  _present: false,
  _reason: null,
  _collected_at: new Date().toISOString(),
  topology: null,
  shards: [],
  collections: [],
  chunk_distribution: [],
  jumbo_chunks: [],
  total_jumbo: 0,
  balancer: null,
  cluster_version: null,
  sharded_databases: [],
  // L11.6 — sharding avancé
  range_deletions: null,
  auto_merger_interval_secs: null,
  timeseries_sharded: [],
  query_settings: null
};

function safeString(value) {
  return value === undefined || value === null ? null : String(value);
}

// Normalise les Long/Int64 (objets {high,low,unsigned} ou $numberLong) en
// Number lisible, sans perdre les petites valeurs.
function asNumber(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "number") return value;
  if (typeof value === "object") {
    if (value.$numberLong !== undefined) return Number(value.$numberLong);
    if (typeof value.low === "number" && typeof value.high === "number") {
      return value.high * 4294967296 + (value.low >>> 0);
    }
  }
  return null;
}

try {
  const hello = db.hello();
  sharding.topology = hello.msg === "isdbgrid" ? "sharded" :
    (hello.setName ? "replica_set" : "standalone");

  if (sharding.topology !== "sharded") {
    sharding._reason = "topologie non shardée (db.hello().msg != isdbgrid)";
  } else {
  const cfg = db.getSiblingDB("config");

  // --- Collections shardées (référentiel) ----------------------------------
  const collDocs = cfg.collections.find({}).toArray();
  const uuidToNs = {};
  for (const c of collDocs) {
    if (c.uuid) uuidToNs[String(c.uuid)] = c._id;
  }

  // Résolution des options Time Series : sur un cluster shardé, l'entrée
  // config.collections d'une collection temporelle est le namespace des
  // buckets (`<base>.system.buckets.<coll>`) et porte `timeseriesFields`
  // (timeField/metaField). On l'exploite en priorité ; sinon on retombe sur
  // listCollections (utile pour une collection temporelle non shardée vue via
  // mongos).
  function timeseriesOptionsOf(namespace, doc) {
    if (doc && doc.timeseriesFields) {
      const ts = doc.timeseriesFields;
      return {
        timeField: ts.timeField !== undefined ? ts.timeField : null,
        metaField: ts.metaField !== undefined ? ts.metaField : null,
        granularity: ts.granularity !== undefined ? ts.granularity : null,
        bucket_namespace: namespace
      };
    }
    try {
      const parts = String(namespace).split(".");
      const dbName = parts.shift();
      const collName = parts.join(".");
      const infos = db.getSiblingDB(dbName).getCollectionInfos({ name: collName });
      if (infos && infos.length > 0 && infos[0].options && infos[0].options.timeseries) {
        const ts = infos[0].options.timeseries;
        return {
          timeField: ts.timeField !== undefined ? ts.timeField : null,
          metaField: ts.metaField !== undefined ? ts.metaField : null,
          granularity: ts.granularity !== undefined ? ts.granularity : null,
          bucket_namespace: null
        };
      }
    } catch (e) {
      return null;
    }
    return null;
  }

  // Un champ de clé de shard « porte » le timeField s'il vaut le timeField
  // ou `control.min.<timeField>` / `control.max.<timeField>` (bucket key).
  function shardKeyReferencesTimeField(shardKeyFields, timeField) {
    if (!timeField) return false;
    for (const f of shardKeyFields || []) {
      if (f === timeField) return true;
      if (f === "control.min." + timeField) return true;
      if (f === "control.max." + timeField) return true;
    }
    return false;
  }

  sharding.collections = collDocs.map(c => {
    const ts = timeseriesOptionsOf(c._id, c);
    return {
      namespace: c._id,
      shard_key: c.key || null,
      unique: c.unique === true,
      no_balance: c.noBalance === true,
      dropped: c.dropped === true,
      // Clé de shard normalisée en liste de noms de champs (pour croiser avec
      // le timeField d'une collection Time Series).
      shard_key_fields: c.key ? Object.keys(c.key) : [],
      timeseries: ts
    };
  });

  // --- Détection Time Series shardée sur la clé de temps --------------------
  // MongoDB 8.0 déprécie l'usage du timeField (ou du bucket key dérivé
  // `control.min.<timeField>`) comme clé de shard. On liste les collections
  // Time Series dont la clé de shard référence le timeField.
  sharding.timeseries_sharded = sharding.collections
    .filter(c => c.timeseries && c.timeseries.timeField &&
      shardKeyReferencesTimeField(c.shard_key_fields, c.timeseries.timeField))
    .map(c => ({
      namespace: c.namespace,
      timeField: c.timeseries.timeField,
      shard_key_fields: c.shard_key_fields
    }));

  // --- Shards ---------------------------------------------------------------
  const shardDocs = cfg.shards.find({}).toArray();
  sharding.shards = shardDocs.map(s => ({
    id: s._id,
    host: s.host,
    state: s.state !== undefined ? s.state : null,
    // s.state === 1 -> shard joignable ; toute autre valeur est un signal.
    state_ok: s.state === 1
  }));

  // --- Distribution des chunks par namespace et par shard -------------------
  // On charge tous les chunks puis on agrège en mémoire : une agrégation
  // $group sur uuid serait spécifique à 8.0, $group sur ns casserait en 8.0.
  const chunkDocs = cfg.chunks.find({}).toArray();
  const distMap = {};
  const collectionAgg = {};

  function emptyShardMap() {
    const map = {};
    for (const s of sharding.shards) map[s.id] = 0;
    return map;
  }

  for (const chunk of chunkDocs) {
    const ns = chunk.ns || uuidToNs[String(chunk.uuid)] || "unknown";
    if (!distMap[ns]) {
      distMap[ns] = { namespace: ns, by_shard: emptyShardMap(), total: 0, jumbo: 0 };
    }
    if (chunk.shard !== undefined && chunk.shard !== null) {
      distMap[ns].by_shard[chunk.shard] = (distMap[ns].by_shard[chunk.shard] || 0) + 1;
    }
    distMap[ns].total += 1;
    if (chunk.jumbo === true) {
      distMap[ns].jumbo += 1;
      // Aucune borne min/max : uniquement l'emplacement du chunk jumbo.
      sharding.jumbo_chunks.push({ namespace: ns, shard: chunk.shard || null });
      sharding.total_jumbo += 1;
    }

    if (!collectionAgg[ns]) collectionAgg[ns] = { jumbo: 0 };
    if (chunk.jumbo === true) collectionAgg[ns].jumbo += 1;
  }

  sharding.chunk_distribution = Object.keys(distMap).sort().map(ns => distMap[ns]);

  // Le total de jumbo peut aussi être dérivé de chunk_distribution.
  sharding.total_jumbo = sharding.jumbo_chunks.length;

  // --- Balancer -------------------------------------------------------------
  let balancerStatus = null;
  try {
    balancerStatus = db.adminCommand({ balancerStatus: 1 });
  } catch (e) {
    balancerStatus = { _present: false, _reason: e.message };
  }

  const settings = cfg.settings.findOne({ _id: "balancer" }) || {};
  sharding.balancer = {
    enabled: sh.getBalancerState(),
    running: balancerStatus && balancerStatus.mode === "full",
    mode: balancerStatus ? safeString(balancerStatus.mode) : null,
    in_balancer_round: balancerStatus ? balancerStatus.inBalancerRound === true : null,
    num_balancer_rounds: balancerStatus ? asNumber(balancerStatus.numBalancerRounds) : null,
    stopped: settings.stopped === true,
    active_window: settings.activeWindow || null
  };

  // --- Version du cluster ---------------------------------------------------
  // config.version est une collection, mais db.version est déjà une fonction :
  // on passe explicitement par getCollection pour éviter la collision.
  const versionDoc = cfg.getCollection("version").findOne({}) || {};
  sharding.cluster_version = {
    cluster_id: versionDoc.clusterId || null,
    min_compatible_version: versionDoc.minCompatibleVersion !== undefined
      ? versionDoc.minCompatibleVersion : null,
    current_version: versionDoc.currentVersion !== undefined
      ? versionDoc.currentVersion : null
  };

  // --- Bases shardées -------------------------------------------------------
  sharding.sharded_databases = cfg.databases.find({}).toArray().map(d => ({
    name: d._id,
    primary: d.primary || null,
    partitioned: d.partitioned === true
  }));

  // --- L11.6 : range deletions en retard -----------------------------------
  // config.rangeDeletions porte les suppressions de plages en attente. On ne
  // conserve AUCUNE borne (les documents contiennent min/max réels) : seuls le
  // namespace, le shard, le drapeau `pending` et l'âge (ms) sortent.
  try {
    const rdDocs = cfg.rangeDeletions.find({}).toArray();
    const now = Date.now();
    let pendingCount = 0;
    const byNs = {};
    const samples = [];
    for (const rd of rdDocs) {
      const isPending = rd.pending === true;
      if (isPending) pendingCount += 1;
      const createdMs = rd.when ? (rd.when.getTime ? rd.when.getTime() : null) : null;
      const ageMs = createdMs !== null ? Math.max(0, now - createdMs) : null;
      byNs[rd.n] = (byNs[rd.n] || 0) + 1;
      if (samples.length < 20) {
        samples.push({
          n: rd.n,
          shard: rd.shard !== undefined ? rd.shard : null,
          pending: isPending,
          age_ms: ageMs
        });
      }
    }
    sharding.range_deletions = {
      total: rdDocs.length,
      pending: pendingCount,
      by_namespace: byNs,
      samples: samples,
      _note: "bornes min/max jamais émises — seuls ns/shard/pending/âge"
    };
  } catch (e) {
    // Collection absente sur les versions/bundles qui ne la créent pas.
    sharding.range_deletions = {
      _present: false,
      _reason: "config.rangeDeletions illisible ou absente"
    };
  }

  // --- L11.6 : autoMergerIntervalSecs (paramètre de cluster 8.0) ------------
  // Le chunk auto-merger est apparu en MongoDB 8.0. On interroge le paramètre
  // de cluster ; sur une version antérieure la commande échoue et la clé vaut
  // null (NA motivé, jamais un crash).
  try {
    const amp = db.adminCommand({ getClusterParameter: "autoMergerIntervalSecs" });
    if (amp && amp.clusterParameters && amp.clusterParameters.length > 0) {
      sharding.auto_merger_interval_secs = asNumber(amp.clusterParameters[0].autoMergerIntervalSecs);
    } else if (amp && amp.autoMergerIntervalSecs !== undefined) {
      sharding.auto_merger_interval_secs = asNumber(amp.autoMergerIntervalSecs);
    } else {
      sharding.auto_merger_interval_secs = null;
    }
  } catch (e) {
    sharding.auto_merger_interval_secs = null;
  }

  // --- L11.6 : setQuerySettings (8.0) --------------------------------------
  // Les query settings (planning) sont apparus en 8.0. On collecte le nombre
  // de réglages définis et une forme normalisée (aucune valeur de requête).
  try {
    const qsRes = db.adminCommand({ getQuerySettings: 1 });
    const settingsArr = (qsRes && qsRes.querySettings) || null;
    if (settingsArr === null) {
      sharding.query_settings = null;
    } else {
      sharding.query_settings = {
        count: settingsArr.length,
        // Aucune valeur littérale : on ne garde que le nombre et l'entité
        // technique.
        entries: settingsArr.slice(0, 50).map(s => ({
          queryShapeHash: s.queryShapeHash !== undefined ? s.queryShapeHash : null,
          hasIndexHints: !!(s.settings && s.settings.indexHints),
          hasQueryPlan: !!(s.settings && s.settings.queryPlan),
          hasRejectPlan: s.settings ? (s.settings.rejectPlans === true) : null
        }))
      };
    }
  } catch (e) {
    sharding.query_settings = null;
  }

  sharding._present = true;
  }
} catch (e) {
  // Message fixe : ne jamais laisser fuiter une chaîne de connexion.
  sharding._present = false;
  sharding._reason = "lecture du référentiel de sharding impossible";
  sharding._error = safeString(e.message);
}

print(JSON.stringify(sharding, null, 2));
