// =============================================================================
//  mgblitzaudit — mg_catalog.js
//  Par base : listCollections, listIndexes, validators, $collStats
//  Remplacer __DBNAME__ par le nom réel avant exécution (fait par mg_collect.sh)
// =============================================================================

const DB_NAME = "__DBNAME__";
const targetDb = db.getSiblingDB(DB_NAME);

const result = {
  _family: "catalog",
  _database: DB_NAME,
  _collected_at: new Date().toISOString(),
  db_stats: null,
  collections: []
};

// --- Stats de la base -------------------------------------------------------
try {
  const stats = targetDb.stats({ scale: 1 });
  result.db_stats = {
    db: stats.db,
    collections: stats.collections,
    views: stats.views,
    objects: stats.objects,
    dataSize: stats.dataSize,
    storageSize: stats.storageSize,
    indexes: stats.indexes,
    indexSize: stats.indexSize,
    totalSize: stats.totalSize,
    fsUsedSize: stats.fsUsedSize,
    fsTotalSize: stats.fsTotalSize,
    ok: stats.ok
  };
} catch (e) {
  result.db_stats = { _present: false, _reason: e.message };
}

// --- Collections ------------------------------------------------------------
let collInfos = [];
try {
  collInfos = targetDb.getCollectionInfos();
} catch (e) {
  result._error_listCollections = e.message;
}

for (const ci of collInfos) {
  const coll = {
    name: ci.name,
    type: ci.type || "collection",
    options: {
      capped: ci.options ? (ci.options.capped || false) : false,
      size: ci.options ? (ci.options.size || null) : null,
      max: ci.options ? (ci.options.max || null) : null,
      validationLevel: ci.options ? (ci.options.validationLevel || null) : null,
      validationAction: ci.options ? (ci.options.validationAction || null) : null,
      // Validator : on conserve la STRUCTURE ($jsonSchema) mais on remplace
      // les enum/pattern par des marqueurs de présence (zero-knowledge)
      validator: null
    },
    idIndex: ci.idIndex || null,
    indexes: [],
    coll_stats: null
  };

  // Sanitiser le validator : remplacer enum et pattern par des marqueurs
  if (ci.options && ci.options.validator) {
    try {
      const sanitizeValidator = (obj) => {
        if (typeof obj !== "object" || obj === null) return obj;
        if (Array.isArray(obj)) return obj.map(sanitizeValidator);
        const out = {};
        for (const [k, v] of Object.entries(obj)) {
          if (k === "enum") {
            out[k] = ["__ZK_ENUM_REDACTED__"];
          } else if (k === "pattern") {
            out[k] = "__ZK_PATTERN_REDACTED__";
          } else {
            out[k] = sanitizeValidator(v);
          }
        }
        return out;
      };
      coll.options.validator = sanitizeValidator(ci.options.validator);
      coll.options._validator_present = true;
    } catch (e) {
      coll.options.validator = { _error: e.message };
    }
  } else {
    coll.options._validator_present = false;
  }

  // Index
  if (ci.type !== "view") {
    try {
      const idxs = targetDb.getCollection(ci.name).getIndexes();
      coll.indexes = idxs.map(idx => ({
        name: idx.name,
        key: idx.key,
        unique: idx.unique || false,
        sparse: idx.sparse || false,
        background: idx.background || false,
        expireAfterSeconds: idx.expireAfterSeconds !== undefined ? idx.expireAfterSeconds : null,
        partialFilterExpression: idx.partialFilterExpression || null,
        weights: idx.weights || null,
        "2dsphereIndexVersion": idx["2dsphereIndexVersion"] || null,
        v: idx.v
      }));
    } catch (e) {
      coll.indexes = [{ _error: e.message }];
    }

    // $collStats
    try {
      const pipeline = [
        {
          $collStats: {
            storageStats: { scale: 1 },
            count: {},
            queryExecStats: {}
          }
        }
      ];
      const csArr = targetDb.getCollection(ci.name).aggregate(pipeline).toArray();
      if (csArr.length > 0) {
        const cs = csArr[0];
        coll.coll_stats = {
          count: cs.count ? cs.count.count : null,
          storageStats: cs.storageStats ? {
            size: cs.storageStats.size,
            count: cs.storageStats.count,
            avgObjSize: cs.storageStats.avgObjSize,
            storageSize: cs.storageStats.storageSize,
            totalIndexSize: cs.storageStats.totalIndexSize,
            indexSizes: cs.storageStats.indexSizes,
            nindexes: cs.storageStats.nindexes,
            totalSize: cs.storageStats.totalSize,
            wiredTiger: cs.storageStats.wiredTiger ? {
              creationString: cs.storageStats.wiredTiger.creationString,
              cache: cs.storageStats.wiredTiger.cache ? {
                "bytes currently in the cache": cs.storageStats.wiredTiger.cache["bytes currently in the cache"],
                "bytes read into cache": cs.storageStats.wiredTiger.cache["bytes read into cache"]
              } : null
            } : null
          } : null,
          queryExecStats: cs.queryExecStats || null
        };
      }
    } catch (e) {
      coll.coll_stats = { _present: false, _reason: e.message };
    }
  }

  result.collections.push(coll);
}

// Si aucune collection trouvée, déclarer explicitement
if (result.collections.length === 0) {
  result._note = "Aucune collection dans cette base, ou droits insuffisants";
}

print(JSON.stringify(result, null, 2));
