// =============================================================================
//  mgblitzaudit — tests/mongo/seed-ALL.js
//  Seed "réaliste" pour MongoDB 8.0 : produit des signaux mesurables pour le
//  harnais tests/mongo/check_findings.py (pas seulement des objets existants).
//
//  Usage :
//    bash /root/work/blitz/drivers/mg-driver.sh seed
//    # ou, si mongosh est déjà connecté au primaire :
//    mongosh mongodb://mongo1:27017/admin --file tests/mongo/seed-ALL.js
//
//  Propriétés :
//    * idempotent : seules les collections préfixées mg_seed_* sont recréées ;
//      les données existantes de blitz_bad_mongo ne sont jamais touchées ;
//    * profilage activé pendant la charge, digest zero-knowledge écrit dans
//      blitz_seed_meta, puis profilage remis à 0 et system.profile supprimé ;
//    * l'index "jamais utilisé" est créé APRÈS la charge : il reste à ops=0 ;
//    * zero-knowledge : aucune donnée métier, aucun secret, aucun mot de passe
//      littéral (le mot de passe du user de test est généré à l'exécution).
//
//  Le harnais attend un délai minimal entre la création de l'index jamais
//  utilisé et la collecte ($indexStats.accesses.since doit être "ancien").
// =============================================================================

const TARGET_DB = "blitz_bad_mongo";
const target = db.getSiblingDB(TARGET_DB);
const SEED_COLLECTIONS = [
  "mg_seed_orders",
  "mg_seed_redundant",
  "mg_seed_ttl",
  "mg_seed_noindex",
  "mg_seed_wide",
  // L11.6
  "mg_seed_frag",
  "mg_seed_timeseries",
  "mg_seed_unbounded",
  "mg_seed_validated",
  "mg_seed_badvalidator"
];
const DOCS_ORDERS = 20000;

function log(msg) {
  print("[seed] " + msg);
}

// --- Digest de profilage (zero-knowledge) -----------------------------------
// On regroupe les entrées system.profile par FORME de requête et on ne garde
// que des compteurs, des durées moyennes et un hash SHA-256 de la forme.
// Aucun prédicat, aucun document, aucun littéral ne sort dans le digest.
const crypto = require("crypto");

// Canonicalise une valeur de prédicat en préservant la STRUCTURE (noms de
// champs et opérateurs pour distinguer deux formes) mais en supprimant toute
// valeur littérale. Le résultat n'est jamais publié : il ne sert qu'au hash.
function canonicalShape(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalShape).join(",") + "]";
  }
  if (value instanceof Date) return "date";
  const kind = typeof value;
  if (kind === "string") return "str";
  if (kind === "number") return "num";
  if (kind === "boolean") return "bool";
  if (kind === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map(function (key) {
      if (key.charAt(0) === "$") {
        return key + ":" + canonicalShape(value[key]);
      }
      return JSON.stringify(key) + ":" + canonicalShape(value[key]);
    }).join(",") + "}";
  }
  return "other";
}

function shapeHash(op, ns, predicate) {
  const canonical = op + "|" + ns + "|" + canonicalShape(predicate);
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

// Construit le digest à partir de system.profile. Forme de sortie :
//   { op, ns, shape_hash, count, avgDocsExamined, avgKeysExamined,
//     avgNreturned, avgMillis, ratio_docs_per_returned }
function buildProfileDigest(targetDb) {
  const entries = targetDb.system.profile.find({}, {
    op: 1,
    ns: 1,
    millis: 1,
    keysExamined: 1,
    docsExamined: 1,
    nreturned: 1,
    command: 1
  }).toArray();

  const groups = new Map();
  for (const entry of entries) {
    const op = entry.op || "unknown";
    const ns = entry.ns || "unknown";
    // Ignorer la lecture de system.profile elle-même (auto-profilage).
    if (ns.endsWith(".system.profile")) {
      continue;
    }
    const predicate = (entry.command &&
      (entry.command.filter || entry.command.query)) || null;
    const hash = shapeHash(op, ns, predicate);
    let group = groups.get(hash);
    if (!group) {
      group = {
        op: op,
        ns: ns,
        shape_hash: hash,
        count: 0,
        sumDocs: 0,
        sumKeys: 0,
        sumReturned: 0,
        sumMillis: 0
      };
      groups.set(hash, group);
    }
    group.count += 1;
    group.sumDocs += Number(entry.docsExamined || 0);
    group.sumKeys += Number(entry.keysExamined || 0);
    group.sumReturned += Number(entry.nreturned || 0);
    group.sumMillis += Number(entry.millis || 0);
  }

  return Array.from(groups.values()).map(function (group) {
    const avgDocs = group.sumDocs / group.count;
    const avgKeys = group.sumKeys / group.count;
    const avgReturned = group.sumReturned / group.count;
    const avgMillis = group.sumMillis / group.count;
    return {
      op: group.op,
      ns: group.ns,
      shape_hash: group.shape_hash,
      count: group.count,
      avgDocsExamined: Math.round(avgDocs * 100) / 100,
      avgKeysExamined: Math.round(avgKeys * 100) / 100,
      avgNreturned: Math.round(avgReturned * 100) / 100,
      avgMillis: Math.round(avgMillis * 100) / 100,
      ratio_docs_per_returned: avgReturned > 0
        ? Math.round((avgDocs / avgReturned) * 100) / 100
        : null
    };
  });
}

const startedAt = new Date();
log("=== mgblitzaudit seed-ALL.js — cible " + TARGET_DB + " ===");

// --- 0. Nettoyage ciblé : uniquement nos collections -----------------------
// Les collections historiques (orders, etc.) ne sont jamais supprimées.
for (const name of SEED_COLLECTIONS) {
  try {
    target.getCollection(name).drop();
    log("drop " + name);
  } catch (e) {
    log("drop ignoré " + name + " : " + e.message);
  }
}

// --- 1. Collection volumineuse à forte cardinalité -------------------------
// 20 000 documents, cust est quasi unique : le planificateur choisit
// réellement l'index sur une égalité cust.
let batch = [];
for (let i = 0; i < DOCS_ORDERS; i++) {
  batch.push({
    cust: "c" + i,
    status: i % 10,
    amount: (i * 37) % 100000,
    region: "r" + (i % 10),
    // rare=1 uniquement sur un document : requête non indexée à très fort
    // ratio docsExamined/nreturned quand elle est exécutée.
    rare: (i === 12345 ? 1 : 0),
    created_at: new Date(Date.now() - i * 1000)
  });
  if (batch.length === 1000) {
    target.getCollection("mg_seed_orders").insertMany(batch);
    batch = [];
  }
}
if (batch.length > 0) {
  target.getCollection("mg_seed_orders").insertMany(batch);
}
log("mg_seed_orders : " + DOCS_ORDERS + " documents insérés");

// Index réellement sollicités par la charge ci-dessous.
target.getCollection("mg_seed_orders").createIndex(
  { cust: 1 }, { name: "ix_seed_cust" }
);
target.getCollection("mg_seed_orders").createIndex(
  { status: 1, amount: 1 }, { name: "ix_seed_status_amount" }
);

// --- 2. Index redondant (préfixe strict d'un autre) ------------------------
const redundantDocs = [];
for (let i = 0; i < 1000; i++) {
  redundantDocs.push({ a: i % 100, b: i % 10 });
}
target.getCollection("mg_seed_redundant").insertMany(redundantDocs);
target.getCollection("mg_seed_redundant").createIndex(
  { a: 1 }, { name: "ix_seed_a" }
);
target.getCollection("mg_seed_redundant").createIndex(
  { a: 1, b: 1 }, { name: "ix_seed_a_b" }
);
log("mg_seed_redundant : ix_seed_a est préfixe de ix_seed_a_b");

// --- 3. TTL dédié, volontairement mal configuré ---------------------------
// TTL sur un champ qui n'est PAS une date + expiration à 1 an : MongoDB
// ignore un TTL non-date et 1 an est une rétention déraisonnable.
const ttlDocs = [];
for (let i = 0; i < 200; i++) {
  ttlDocs.push({
    ts: new Date(Date.now() - i * 86400000),
    not_a_date: "retention-" + i,
    level: i % 5
  });
}
target.getCollection("mg_seed_ttl").insertMany(ttlDocs);
target.getCollection("mg_seed_ttl").createIndex(
  { not_a_date: 1 },
  { name: "ix_seed_ttl_bad", expireAfterSeconds: 31536000 }
);
target.getCollection("mg_seed_ttl").createIndex(
  { ts: 1 },
  { name: "ix_seed_ttl_ok", expireAfterSeconds: 2592000 }
);
log("mg_seed_ttl : TTL mal configuré (non-date, 365 jours) + TTL correct (30 jours)");

// --- 4. Collection sans aucun index secondaire ----------------------------
const noIndexDocs = [];
for (let i = 0; i < 2000; i++) {
  noIndexDocs.push({
    unindexed_key: "u" + (i % 50),
    value: i,
    created_at: new Date()
  });
}
target.getCollection("mg_seed_noindex").insertMany(noIndexDocs);
log("mg_seed_noindex : 2000 documents, aucun index secondaire");

// --- 5. Index très large / mal ordonné ------------------------------------
// 6 champs, commence par un champ à faible cardinalité (status) : mauvais
// ordre pour la sélectivité et clé très large.
const wideDocs = [];
for (let i = 0; i < 1000; i++) {
  wideDocs.push({
    status: i % 10,
    amount: i,
    cust: "w" + i,
    region: "r" + (i % 10),
    created_at: new Date(),
    payload_prefix: "p" + (i % 100)
  });
}
target.getCollection("mg_seed_wide").insertMany(wideDocs);
target.getCollection("mg_seed_wide").createIndex(
  {
    status: 1,
    amount: 1,
    cust: 1,
    region: 1,
    created_at: 1,
    payload_prefix: 1
  },
  { name: "ix_seed_wide_bad" }
);
log("mg_seed_wide : index 6 champs mal ordonné (status en tête)");

// --- 5b. L11.6 — Fragmentation WiredTiger ---------------------------------
// On insère puis supprime massivement : freeStorageSize devient non nul
// (espace libéré réutilisable), mesurable via $collStats.storageStats.
const fragDocs = [];
for (let i = 0; i < 5000; i++) {
  fragDocs.push({ k: i, payload: "x".repeat(200) });
  if (fragDocs.length === 1000) {
    target.getCollection("mg_seed_frag").insertMany(fragDocs);
    fragDocs.length = 0;
  }
}
if (fragDocs.length > 0) target.getCollection("mg_seed_frag").insertMany(fragDocs);
target.getCollection("mg_seed_frag").deleteMany({ k: { $lt: 4000 } });
target.getCollection("mg_seed_frag").createIndex({ k: 1 }, { name: "ix_seed_frag_k" });
log("mg_seed_frag : 5000 insérés, 4000 supprimés (fragmentation mesurable)");

// --- 5c. L11.6 — Time Series ----------------------------------------------
// Collection Time Series standard : sert de témoin pour les stats de buckets
// ($collStats.storageStats.timeseries) et pour la détection timeField.
try {
  target.createCollection("mg_seed_timeseries", {
    timeseries: {
      timeField: "ts",
      metaField: "sensor",
      granularity: "seconds"
    }
  });
  const tsDocs = [];
  for (let i = 0; i < 3000; i++) {
    tsDocs.push({
      ts: new Date(Date.now() - i * 1000),
      sensor: "s" + (i % 5),
      value: i % 100
    });
    if (tsDocs.length === 500) {
      target.getCollection("mg_seed_timeseries").insertMany(tsDocs);
      tsDocs.length = 0;
    }
  }
  if (tsDocs.length > 0) target.getCollection("mg_seed_timeseries").insertMany(tsDocs);
  log("mg_seed_timeseries : 3000 mesures insérées");
} catch (e) {
  log("createCollection timeseries ignorée : " + e.message);
}

// --- 5d. L11.6 — Index multikey sur champ tableau non borné ----------------
// Tableau de >= 100 éléments sur un champ indexé : un index multikey sur un
// tableau non borné explose (une entrée par élément). L'échantillon d'un
// document relevé par la collecte doit l'exposer.
const unboundedDocs = [];
for (let i = 0; i < 500; i++) {
  unboundedDocs.push({
    owner: "o" + i,
    tags: Array.from({ length: 150 }, (_, j) => "tag_" + i + "_" + j)
  });
}
target.getCollection("mg_seed_unbounded").insertMany(unboundedDocs);
target.getCollection("mg_seed_unbounded").createIndex({ tags: 1 }, { name: "ix_seed_tags" });
log("mg_seed_unbounded : 500 documents, index multikey sur 'tags' (150 éléments)");

// --- 5e. L11.6 — Validateurs : un valideur cohérent ------------------------
// Collection AVEC valideur correct : doit être reconnue comme protégée.
try {
  target.createCollection("mg_seed_validated", {
    validator: {
      $jsonSchema: {
        bsonType: "object",
        required: ["name", "status"],
        properties: {
          name: { bsonType: "string" },
          status: { enum: ["active", "inactive"] }
        }
      }
    },
    validationLevel: "strict",
    validationAction: "error"
  });
  target.getCollection("mg_seed_validated").insertOne({ name: "ok", status: "active" });
  log("mg_seed_validated : valideur $jsonSchema strict/error posé");
} catch (e) {
  log("createCollection validated ignorée : " + e.message);
}

// --- 5f. L11.6 — Validateur incohérent ------------------------------------
// Valideur présent mais DÉSACTIVÉ en pratique (validationLevel: off) et qui
// n'alerte pas (validationAction: warn) : la validation n'est pas appliquée.
try {
  target.createCollection("mg_seed_badvalidator", {
    validator: {
      $jsonSchema: {
        bsonType: "object",
        required: ["never_present_field"]
      }
    },
    validationLevel: "off",
    validationAction: "warn"
  });
  target.getCollection("mg_seed_badvalidator").insertOne({ anything: 1 });
  log("mg_seed_badvalidator : valideur présent mais validationLevel=off, action=warn");
} catch (e) {
  log("createCollection badvalidator ignorée : " + e.message);
}


// --- 6. Charge : scans et ratios élevés, profilage puis retour à 0 --------
// Le profilage est activé UNIQUEMENT pour générer de vraies entrées
// system.profile, puis remis à 0 à la fin (exigence du lot).
let profilerReset = false;
try {
  // Agrandir system.profile avant la charge : la taille par défaut (~1 Mo)
  // évince les premières entrées et rendrait le digest incomplet. On coupe
  // le profiler, on recrée la collection plafonnée à 16 Mo, puis on active.
  try {
    target.setProfilingLevel(0);
  } catch (e) {
    log("mise à 0 avant recréation ignorée : " + e.message);
  }
  try {
    target.getCollection("system.profile").drop();
  } catch (e) {
    log("suppression system.profile avant charge ignorée : " + e.message);
  }
  try {
    target.createCollection("system.profile", {
      capped: true,
      size: 16 * 1024 * 1024
    });
  } catch (e) {
    log("création system.profile 16 Mo ignorée : " + e.message);
  }

  target.setProfilingLevel(2);
  log("profilage activé (niveau 2)");

  // Requêtes servies par ix_seed_cust (égalité sur forte cardinalité).
  for (let k = 0; k < 240; k++) {
    const c = "c" + ((k * 97) % DOCS_ORDERS);
    target.getCollection("mg_seed_orders").find({ cust: c }).limit(3).toArray();
  }

  // Requêtes servies par ix_seed_status_amount.
  for (let k = 0; k < 240; k++) {
    target.getCollection("mg_seed_orders").find({
      status: k % 10,
      amount: { $gte: (k * 13) % 5000 }
    }).limit(20).toArray();
  }

  // Collection scans fréquents sur un champ non indexé (region).
  for (let k = 0; k < 150; k++) {
    target.getCollection("mg_seed_orders")
      .find({ region: "r" + (k % 10) }).toArray();
  }

  // Fort ratio docsExamined/nreturned : rare=1 ne matche qu'un document
  // mais aucun index ne couvre rare.
  for (let k = 0; k < 60; k++) {
    target.getCollection("mg_seed_orders").find({ rare: 1 }).toArray();
  }

  // Scans sur la collection sans index.
  for (let k = 0; k < 120; k++) {
    target.getCollection("mg_seed_noindex")
      .find({ unindexed_key: "u" + (k % 50) }).toArray();
  }

  // Construire le digest AVANT de remettre le profilage à 0 : c'est la seule
  // fenêtre où system.profile contient les entrées de la charge.
  const profileDigest = buildProfileDigest(target);
  log("digest calculé : " + profileDigest.length + " forme(s) de requête");

  // Écrire le digest dans blitz_seed_meta (document unique). C'est le seed
  // qui produit la preuve, pas la collecte : on ne laisse jamais un profiler
  // allumé chez le client.
  target.getCollection("blitz_seed_meta").replaceOne(
    { _id: "profile_digest" },
    {
      _id: "profile_digest",
      profile_digest: profileDigest,
      generated_at: new Date(),
      source: "seed-ALL.js"
    },
    { upsert: true }
  );
  log("digest écrit dans " + TARGET_DB + ".blitz_seed_meta");

  target.setProfilingLevel(0);
  profilerReset = true;
  log("profilage remis à 0");

  // Supprimer system.profile : aucune trace de prédicat ne reste sur la cible.
  try {
    target.getCollection("system.profile").drop();
    log("system.profile supprimé");
  } catch (e) {
    log("suppression system.profile ignorée : " + e.message);
  }
} finally {
  if (!profilerReset) {
    try {
      target.setProfilingLevel(0);
      log("profilage remis à 0 (finally)");
    } catch (e) {
      log("échec remise profilage à 0 : " + e.message);
    }
  }
}

// --- 7. Index jamais utilisé : créé APRÈS la charge ------------------------
// Aucune requête ne référence never_field. accesses.ops doit rester à 0.
target.getCollection("mg_seed_orders").createIndex(
  { never_field: 1 }, { name: "ix_seed_never_used" }
);
log("mg_seed_orders : ix_seed_never_used créé après la charge (ops=0)");

// --- 8. Weakness de stabilité : write concern majoritaire absent ----------
// Défaut explicite w:1 sur le cluster de test (planted weakness STAB-M03).
try {
  const rwc = db.adminCommand({
    setDefaultRWConcern: 1,
    defaultWriteConcern: { w: 1 },
    writeConcern: { w: "majority" }
  });
  log("defaultRWConcern explicite w:1 (ok=" + rwc.ok + ")");
} catch (e) {
  log("setDefaultRWConcern ignoré : " + e.message);
}

// --- 9. Weakness de sécurité : utilisateur trop privilégié ---------------
// Mot de passe généré à l'exécution : aucun littéral dans le fichier et
// aucun secret dans le bundle (mg_security.js ne conserve que le TYPE).
try {
  const adminDb = db.getSiblingDB("admin");
  try {
    adminDb.dropUser("mg_seed_overprivileged");
  } catch (e) {
    // absent : rien à faire
  }
  const generatedPwd = "Seed-" + Math.random().toString(36).slice(2) +
    "-" + Date.now();
  adminDb.createUser({
    user: "mg_seed_overprivileged",
    pwd: generatedPwd,
    roles: [{ role: "root", db: "admin" }]
  });
  log("utilisateur mg_seed_overprivileged créé avec le rôle root");
} catch (e) {
  log("création utilisateur ignorée : " + e.message);
}

const elapsedMs = Date.now() - startedAt.getTime();
log("=== seed terminé en " + elapsedMs + " ms ===");
log("attendre >= 120 s avant la collecte pour que $indexStats.accesses.since");
log("soit considéré comme suffisamment ancien (garde-fou faux positif).");
