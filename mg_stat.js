// =============================================================================
//  mgblitzaudit — mg_stat.js
//  Par base : $indexStats, profiling status, counters
//  Remplacer __DBNAME__ par le nom réel avant exécution (fait par mg_collect.sh)
// =============================================================================

const DB_NAME = "__DBNAME__";
const targetDb = db.getSiblingDB(DB_NAME);

const result = {
  _family: "stat",
  _database: DB_NAME,
  _collected_at: new Date().toISOString(),
  _node: db.adminCommand({ serverStatus: 1 }).host,
  profiling_status: null,
  system_profile_digest: null,
  collections_index_stats: [],
  collections_ops_counters: []
};

// --- Statut du profiler -----------------------------------------------------
try {
  const ps = targetDb.getProfilingStatus();
  result.profiling_status = {
    was: ps.was,
    slowms: ps.slowms,
    sampleRate: ps.sampleRate !== undefined ? ps.sampleRate : null,
    filter: ps.filter || null
  };
} catch (e) {
  result.profiling_status = { _present: false, _reason: e.message };
}

// --- $indexStats par collection ----------------------------------------------
// L11.9 : les collections Time Series sont listées avec type "timeseries" sur
// MongoDB 9 (8.0 les exposait comme "collection"). On inclut les deux types ;
// une collection temporelle n'a d'index utilisateur que sur les mesures, mais
// `$indexStats` y répond légitimement (aucune erreur -> un fichier stat
// non vide, pas un `[]` ambigu).
let collNames = [];
try {
  collNames = targetDb.getCollectionInfos({ type: "collection" }).map(c => c.name);
  const tsNames = targetDb.getCollectionInfos({ type: "timeseries" }).map(c => c.name);
  for (const n of tsNames) {
    if (collNames.indexOf(n) === -1) collNames.push(n);
  }
} catch (e) {
  result._error_listCollections = e.message;
}

for (const collName of collNames) {
  const entry = {
    collection: collName,
    index_stats: [],
    _error: null
  };

  try {
    const stats = targetDb.getCollection(collName).aggregate([{ $indexStats: {} }]).toArray();
    entry.index_stats = stats.map(s => ({
      name: s.name,
      key: s.key,
      host: s.host,
      accesses: {
        // MongoDB 8.x renvoie un Long ({high,low,unsigned}) ; on normalise en
        // nombre pour un bundle lisible et comparable entre versions.
        ops: s.accesses ? Number(s.accesses.ops) : null,
        since: s.accesses ? s.accesses.since : null
      },
      spec: {
        // Juste la clé et les options importantes, pas de données
        key: s.spec ? s.spec.key : null,
        unique: s.spec ? (s.spec.unique || false) : false,
        sparse: s.spec ? (s.spec.sparse || false) : false,
        expireAfterSeconds: s.spec ? (s.spec.expireAfterSeconds !== undefined ? s.spec.expireAfterSeconds : null) : null
      },
      building: s.building || false
    }));
  } catch (e) {
    entry._error = e.message;
  }

  result.collections_index_stats.push(entry);
}

// --- Compteurs d'opérations par collection (via $collStats) -----------------
for (const collName of collNames) {
  try {
    const opsArr = targetDb.getCollection(collName).aggregate([
      { $collStats: { count: {}, queryExecStats: {} } }
    ]).toArray();
    if (opsArr.length > 0) {
      const ops = opsArr[0];
      result.collections_ops_counters.push({
        collection: collName,
        count: ops.count ? ops.count.count : null,
        queryExecStats: ops.queryExecStats || null
      });
    }
  } catch (e) {
    result.collections_ops_counters.push({
      collection: collName,
      _error: e.message
    });
  }
}

// --- Digest normalisé de system.profile (si profiler actif) ----------------
// Règle zero-knowledge : littéraux → "?", pas de command brut
if (result.profiling_status && result.profiling_status.was > 0) {
  try {
    // Lire au plus 200 entrées du profiler (plus récentes)
    const profileDocs = targetDb.system.profile
      .find({}, { _id: 0, op: 1, ns: 1, millis: 1, planSummary: 1,
                   keysExamined: 1, docsExamined: 1, nreturned: 1,
                   "command.filter": 1, ts: 1 })
      .sort({ ts: -1 })
      .limit(200)
      .toArray();

    // Normaliser : remplacer les valeurs littérales dans command.filter
    const normalizeValue = (v) => {
      if (typeof v === "string") return "?";
      if (typeof v === "number") return 0;
      if (typeof v === "boolean") return false;
      if (v instanceof Date) return "?";
      if (v === null) return null;
      if (Array.isArray(v)) return v.map(normalizeValue);
      if (typeof v === "object") {
        const out = {};
        for (const [k, val] of Object.entries(v)) {
          // Conserver les opérateurs MongoDB ($gt, $in, etc.)
          if (k.startsWith("$")) {
            out[k] = normalizeValue(val);
          } else {
            out[k] = "?";
          }
        }
        return out;
      }
      return "?";
    };

    result.system_profile_digest = profileDocs.map(doc => ({
      op: doc.op,
      ns: doc.ns,
      millis: doc.millis,
      planSummary: doc.planSummary,
      keysExamined: doc.keysExamined,
      docsExamined: doc.docsExamined,
      nreturned: doc.nreturned,
      ts: doc.ts,
      // Filtre normalisé (aucune valeur)
      command_filter_normalized: doc.command && doc.command.filter
        ? normalizeValue(doc.command.filter)
        : null
    }));

    result._profile_note = "command normalisé (littéraux remplacés par ?)";
  } catch (e) {
    result.system_profile_digest = { _present: false, _reason: e.message };
  }
} else {
  result.system_profile_digest = {
    _present: false,
    _reason: "profiler désactivé (was:0) — aucune visibilité sur les requêtes lentes"
  };
}

print(JSON.stringify(result, null, 2));
