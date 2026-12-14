// =============================================================================
//  mgblitzaudit — tests/mongo/seed-sharded.js
//  Seed d'un cluster shardé (à jouer via mongos), idempotent.
//
//  Usage :
//    MG_CONTAINER=mongos1 bash /root/work/blitz/drivers/mg-driver.sh seed \
//      /root/work/mgblitz/collect/tests/mongo/seed-sharded.js
//
//  Ce fichier n'altère pas seed-ALL.js : il crée sa propre base de test
//  (blitz_sharded_test) et ne touche à aucune autre base.
//
//  Ce qu'il plante, pour que le volet sharding et les contrôles SHARD-* aient
//  du signal :
//    1. active le sharding sur une base dédiée ;
//    2. collection shardée par HASH sur une clé à forte cardinalité, répartie
//       d'emblée sur les deux shards ;
//    3. collection shardée par RANGE, découpée en 8 chunks puis concentrée sur
//       un seul shard -> déséquilibre mesurable (SHARD-M03) ;
//    4. marque un chunk `jumbo: true` (SHARD-M01). L'écriture se fait dans
//       config.chunks : c'est le même champ que pose le serveur quand un chunk
//       dépasse la taille maximale ; on l'injecte ici volontairement pour le
//       test, faute de pouvoir générer un chunk > 128 Mo sur un petit fixture ;
//    5. laisse le balancer ARRÊTÉ avec des chunks déséquilibrés (SHARD-M04) ;
//    6. exécute des requêtes pour alimenter $indexStats / $collStats.
//
//  Zero-knowledge : uniquement des données synthétiques ("cN", "rN"), aucun
//  secret, aucun mot de passe littéral.
// =============================================================================

const TARGET_DB = "blitz_sharded_test";
const HASH_COLL = "mg_shard_hashed";
const RANGE_COLL = "mg_shard_range";
const HASH_NS = TARGET_DB + "." + HASH_COLL;
const RANGE_NS = TARGET_DB + "." + RANGE_COLL;
const HASH_DOCS = 4000;
const RANGE_DOCS = 2000;
const RANGE_SPLITS = [250, 500, 750, 1000, 1250, 1500, 1750];

const target = db.getSiblingDB(TARGET_DB);
const cfg = db.getSiblingDB("config");

function log(msg) {
  print("[seed-sharded] " + msg);
}

// Résout le document de collection shardée et renvoie ses chunks.
// MongoDB 8.0 : chunk.uuid ; MongoDB 6.0/7.0 : chunk.ns + chunk.uuid.
function chunksOf(namespace) {
  const coll = cfg.collections.findOne({ _id: namespace });
  if (!coll) return [];
  const query = coll.uuid ? { uuid: coll.uuid } : { ns: namespace };
  return cfg.chunks.find(query).toArray();
}

function distributionOf(namespace) {
  const dist = {};
  for (const s of cfg.shards.find({}).toArray()) dist[s._id] = 0;
  for (const chunk of chunksOf(namespace)) {
    if (chunk.shard) dist[chunk.shard] = (dist[chunk.shard] || 0) + 1;
  }
  return dist;
}

log("=== seed-sharded.js — cible " + TARGET_DB + " ===");

// --- 0. Balancer arrêté pendant la mise en place ---------------------------
// Il est laissé arrêté à la fin : c'est la faiblesse plantée SHARD-M04 qui
// exige « balancer inactif alors que des chunks sont déséquilibrés ».
try {
  sh.stopBalancer();
  log("balancer arrêté (état=" + sh.getBalancerState() + ")");
} catch (e) {
  log("stopBalancer ignoré : " + e.message);
}

// --- 1. Nettoyage ciblé (idempotence) --------------------------------------
for (const name of [HASH_COLL, RANGE_COLL]) {
  try {
    target.getCollection(name).drop();
    log("drop " + name);
  } catch (e) {
    log("drop ignoré " + name + " : " + e.message);
  }
}

// --- 2. Activation du sharding --------------------------------------------
try {
  sh.enableSharding(TARGET_DB);
  log("sharding activé sur " + TARGET_DB);
} catch (e) {
  // 23 = AlreadyInitialized : la base était déjà shardée, rejouable.
  log("enableSharding ignoré : " + e.message);
}

// --- 3. Collection shardée par HASH (forte cardinalité) --------------------
// MongoDB pré-découpe une clé hashed en deux chunks et les répartit déjà sur
// les shards ; l'insertion fait vivre les deux chunks.
try {
  sh.shardCollection(HASH_NS, { cust: "hashed" });
  log("shardCollection hash " + HASH_NS);
} catch (e) {
  log("shardCollection hash ignoré : " + e.message);
}

const hashDocs = [];
for (let i = 0; i < HASH_DOCS; i++) {
  hashDocs.push({ cust: "c" + i, region: "r" + (i % 10), amount: i });
  if (hashDocs.length === 1000) {
    target.getCollection(HASH_COLL).insertMany(hashDocs);
    hashDocs.length = 0;
  }
}
if (hashDocs.length > 0) target.getCollection(HASH_COLL).insertMany(hashDocs);
target.getCollection(HASH_COLL).createIndex({ region: 1 }, { name: "ix_shard_region" });
log("hash : " + HASH_DOCS + " documents ; distribution=" +
  JSON.stringify(distributionOf(HASH_NS)));

// --- 4. Collection shardée par RANGE + déséquilibre ------------------------
try {
  sh.shardCollection(RANGE_NS, { r: 1 });
  log("shardCollection range " + RANGE_NS);
} catch (e) {
  log("shardCollection range ignoré : " + e.message);
}

const rangeDocs = [];
for (let i = 0; i < RANGE_DOCS; i++) {
  rangeDocs.push({ r: i, bucket: i % 100, label: "row-" + i });
  if (rangeDocs.length === 500) {
    target.getCollection(RANGE_COLL).insertMany(rangeDocs);
    rangeDocs.length = 0;
  }
}
if (rangeDocs.length > 0) target.getCollection(RANGE_COLL).insertMany(rangeDocs);
log("range : " + RANGE_DOCS + " documents insérés");

// Découpage en 8 chunks (7 points de split).
for (const boundary of RANGE_SPLITS) {
  try {
    sh.splitAt(RANGE_NS, { r: boundary });
  } catch (e) {
    log("splitAt r=" + boundary + " ignoré : " + e.message);
  }
}

// Concentre les chunks sur le shard primaire de la base et n'en laisse qu'un
// sur un autre shard : déséquilibre volontaire, conservé car le balancer est
// arrêté.
const primaryShard = (cfg.databases.findOne({ _id: TARGET_DB }) || {}).primary || null;
const shardIds = cfg.shards.find({}).sort({ _id: 1 }).toArray().map(s => s._id);
const otherShard = shardIds.find(id => id !== primaryShard) || shardIds[0];
try {
  sh.moveChunk(RANGE_NS, { r: 1800 }, otherShard);
  log("moveChunk range r=1800 -> " + otherShard);
} catch (e) {
  log("moveChunk range ignoré : " + e.message);
}
target.getCollection(RANGE_COLL).createIndex({ bucket: 1 }, { name: "ix_shard_bucket" });
log("range : distribution=" + JSON.stringify(distributionOf(RANGE_NS)));

// --- 5. Marqueur jumbo -----------------------------------------------------
// On pose jumbo:true sur un chunk de la collection range. Le drapeau se pose
// normalement côté serveur lorsqu'un chunk dépasse maxChunkSizeBytes ; ici on
// l'injecte directement (test uniquement). Aucune borne min/max n'est écrite
// dans le bundle : seul le drapeau et le shard sortent.
try {
  const chunk = chunksOf(RANGE_NS)[0];
  if (chunk) {
    cfg.chunks.updateOne({ _id: chunk._id }, { $set: { jumbo: true } });
    log("chunk " + String(chunk._id) + " marqué jumbo:true (shard=" + chunk.shard + ")");
  } else {
    log("aucun chunk range à marquer jumbo");
  }
} catch (e) {
  log("marquage jumbo ignoré : " + e.message);
}

// --- 6. Requêtes : $indexStats / $collStats --------------------------------
try {
  for (let k = 0; k < 120; k++) {
    target.getCollection(HASH_COLL).find({ region: "r" + (k % 10) }).limit(5).toArray();
  }
  for (let k = 0; k < 120; k++) {
    target.getCollection(RANGE_COLL).find({ r: { $gte: k * 10, $lt: k * 10 + 10 } }).limit(5).toArray();
  }
  target.getCollection(HASH_COLL).aggregate([
    { $collStats: { count: {}, queryExecStats: {} } }
  ]).toArray();
  target.getCollection(RANGE_COLL).aggregate([
    { $collStats: { count: {}, queryExecStats: {} } }
  ]).toArray();
  log("requêtes exécutées ($indexStats / $collStats alimentés)");
} catch (e) {
  log("exécution des requêtes ignorée : " + e.message);
}

// --- 7. Faiblesse de stabilité partagée avec le fixture RS -----------------
// Même marqueur que seed-ALL.js : write concern par défaut w:1, pour que
// STAB-M03 reste concluant sur ce fixture shardé.
try {
  const rwc = db.adminCommand({
    setDefaultRWConcern: 1,
    defaultWriteConcern: { w: 1 },
    writeConcern: { w: "majority" }
  });
  log("defaultRWConcern w:1 (ok=" + rwc.ok + ")");
} catch (e) {
  log("setDefaultRWConcern ignoré : " + e.message);
}

log("balancer final=" + sh.getBalancerState() +
  " ; hash=" + JSON.stringify(distributionOf(HASH_NS)) +
  " ; range=" + JSON.stringify(distributionOf(RANGE_NS)));
log("=== seed-sharded terminé ===");
