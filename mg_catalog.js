// =============================================================================
//  mgblitzaudit — mg_catalog.js
//  Par base : listCollections, listIndexes, validators, $collStats
//  Remplacer __DBNAME__ par le nom réel avant exécution (fait par mg_collect.sh)
//
//  L11.6 ajoute par collection : freeStorageSize (fragmentation WiredTiger),
//  l'empreinte Time Series ($collStats.storageStats.timeseries), les orphelins
//  (numOrphanDocs) et une détection mesurée des index sur champ tableau non
//  borné (échantillon d'un document, jamais la valeur).
// =============================================================================

const DB_NAME = "__DBNAME__";
const targetDb = db.getSiblingDB(DB_NAME);

// Seuil « tableau non borné » : au-delà, un index multikey sur ce champ
// gonfle sans limite mesurable. Documenté dans docs/COVERAGE.md.
const UNBOUNDED_ARRAY_MIN = 100;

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

// Normalise un type de valeur en une étiquette stable (aucune valeur émise).
function valueType(v) {
  if (v === null || v === undefined) return "null";
  if (Array.isArray(v)) return "array";
  if (v instanceof Date) return "date";
  const t = typeof v;
  if (t === "object") {
    if (v._bsontype) return String(v._bsontype).toLowerCase();
    return "object";
  }
  return t; // string, number, boolean, bigint...
}

// Détection mesurée des index susceptibles d'être multikey sur un champ
// tableau. On échantillonne UN document et on relève, pour chaque champ de
// clé d'index, si sa valeur est un tableau et sa longueur. Aucune valeur n'est
// publiée — uniquement nom de champ, type et longueur.
function sampleUnboundedArrays(collection, indexes) {
  const indexFields = [];
  for (const idx of indexes) {
    if (!idx.key || typeof idx.key !== "object") continue;
    for (const field of Object.keys(idx.key)) {
      if (field !== "_id" && indexFields.indexOf(field) === -1) {
        indexFields.push(field);
      }
    }
  }
  if (indexFields.length === 0) return { sampled: false, fields: [], unbounded: [] };

  const projection = { _id: 0 };
  for (const f of indexFields) projection[f] = 1;
  const doc = collection.findOne({}, projection);
  if (!doc) return { sampled: false, fields: [], unbounded: [] };

  const fields = [];
  const unbounded = [];
  for (const f of indexFields) {
    const v = doc[f];
    if (v === undefined) continue;
    const entry = { field: f, type: valueType(v), array_len: null };
    if (Array.isArray(v)) {
      entry.array_len = v.length;
      if (v.length >= UNBOUNDED_ARRAY_MIN) unbounded.push({ field: f, array_len: v.length });
    }
    fields.push(entry);
  }
  return { sampled: true, fields: fields, unbounded: unbounded };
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
      // L11.6 — options Time Series (timeField/metaField/granularity).
      timeseries: (ci.options && ci.options.timeseries)
        ? {
            timeField: ci.options.timeseries.timeField !== undefined
              ? ci.options.timeseries.timeField : null,
            metaField: ci.options.timeseries.metaField !== undefined
              ? ci.options.timeseries.metaField : null,
            granularity: ci.options.timeseries.granularity !== undefined
              ? ci.options.timeseries.granularity : null
          }
        : null,
      // Validator : on conserve la STRUCTURE ($jsonSchema) mais on remplace
      // les enum/pattern par des marqueurs de présence (zero-knowledge)
      validator: null
    },
    idIndex: ci.idIndex || null,
    indexes: [],
    coll_stats: null,
    fragmentation: null,
    timeseries_stats: null,
    orphan_docs: null,
    multikey_sample: null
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
            // L11.6 — fragmentation : espace libéré réutilisable (8.0+).
            freeStorageSize: cs.storageStats.freeStorageSize !== undefined
              ? cs.storageStats.freeStorageSize : null,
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

        // Fragmentation : ratio d'espace libre sur l'espace alloué.
        const st = cs.storageStats || {};
        if (typeof st.freeStorageSize === "number" &&
            typeof st.storageSize === "number" && st.storageSize > 0) {
          coll.fragmentation = {
            free_storage_size: st.freeStorageSize,
            storage_size: st.storageSize,
            free_ratio: st.freeStorageSize / st.storageSize
          };
        }

        // L11.6 — stats Time Series ($collStats.storageStats.timeseries).
        if (cs.storageStats && cs.storageStats.timeseries) {
          const ts = cs.storageStats.timeseries;
          coll.timeseries_stats = {
            bucketsNs: ts.bucketsNs !== undefined ? ts.bucketsNs : null,
            bucketCount: ts.bucketCount !== undefined ? ts.bucketCount : null,
            numBucketInserts: ts.numBucketInserts !== undefined ? ts.numBucketInserts : null,
            numBucketUpdates: ts.numBucketUpdates !== undefined ? ts.numBucketUpdates : null,
            numBucketsClosedDueToSize: ts.numBucketsClosedDueToSize !== undefined
              ? ts.numBucketsClosedDueToSize : null,
            numBucketsClosedDueToMemoryThreshold:
              ts.numBucketsClosedDueToMemoryThreshold !== undefined
                ? ts.numBucketsClosedDueToMemoryThreshold : null,
            numBucketsClosedDueToCount: ts.numBucketsClosedDueToCount !== undefined
              ? ts.numBucketsClosedDueToCount : null,
            numBucketsClosedDueToSchemaChange:
              ts.numBucketsClosedDueToSchemaChange !== undefined
                ? ts.numBucketsClosedDueToSchemaChange : null
          };
        }

        // L11.6 — orphelins (numOrphanDocs, présent sur un nœud shard avec
        // rangeDeleter activé ; absent sinon -> null).
        if (cs.storageStats && typeof cs.storageStats.numOrphanDocs === "number") {
          coll.orphan_docs = cs.storageStats.numOrphanDocs;
        }
      }
    } catch (e) {
      coll.coll_stats = { _present: false, _reason: e.message };
    }

    // L11.6 — échantillon multikey (un document) : array non borné.
    try {
      coll.multikey_sample = sampleUnboundedArrays(
        targetDb.getCollection(ci.name), coll.indexes);
    } catch (e) {
      coll.multikey_sample = { _present: false, _reason: e.message };
    }
  }

  result.collections.push(coll);
}

// Si aucune collection trouvée, déclarer explicitement
if (result.collections.length === 0) {
  result._note = "Aucune collection dans cette base, ou droits insuffisants";
}

print(JSON.stringify(result, null, 2));
