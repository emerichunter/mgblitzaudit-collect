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
  sharded_databases: []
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

  sharding.collections = collDocs.map(c => ({
    namespace: c._id,
    shard_key: c.key || null,
    unique: c.unique === true,
    no_balance: c.noBalance === true,
    dropped: c.dropped === true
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

  sharding._present = true;
  }
} catch (e) {
  // Message fixe : ne jamais laisser fuiter une chaîne de connexion.
  sharding._present = false;
  sharding._reason = "lecture du référentiel de sharding impossible";
  sharding._error = safeString(e.message);
}

print(JSON.stringify(sharding, null, 2));
