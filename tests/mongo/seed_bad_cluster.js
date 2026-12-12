// =============================================================================
//  mgblitzaudit — tests/mongo/seed_bad_cluster.js
//  Plante volontairement un cluster MongoDB avec toutes les faiblesses
//  que le collecteur doit détecter.
//  Usage: mongosh mongodb://root:rootpass@localhost:27018/admin seed_bad_cluster.js
// =============================================================================

print("=== mgblitzaudit seed_bad_cluster.js ===");
print("Plantation des faiblesses de test...");

// --- 1. Base "appdb" avec faiblesses de schéma et d'index -----------------
const appdb = db.getSiblingDB("appdb");

// Collection sans validator (faiblesse : absence de validation de schéma)
appdb.getCollection("events").drop();
appdb.createCollection("events");
// Insérer des données de test (docuements énormes simulés via un tableau)
// NB : on insère des métadonnées, pas des données sensibles
for (let i = 0; i < 50; i++) {
  appdb.events.insertOne({
    _id: new ObjectId(),
    type: "click",
    // Tableau potentiellement non borné (anti-pattern)
    tags: Array.from({length: 100}, (_, j) => "tag_" + j),
    createdAt: new Date()
  });
}
print("OK: collection 'events' créée (sans validator, tableau non borné)");

// Collection de logs SANS index TTL (faiblesse : croissance non bornée)
appdb.getCollection("logs").drop();
appdb.createCollection("logs");
appdb.logs.insertMany([
  { level: "INFO", msg: "démarrage", ts: new Date() },
  { level: "ERROR", msg: "erreur connexion", ts: new Date() }
]);
// NB : pas d'index TTL sur ts → croissance non bornée
print("OK: collection 'logs' créée (sans TTL)");

// Collection "users" avec index SCRAM-SHA-1 (faiblesse sécurité)
// Sera détecté via getUsers() pas via les données
appdb.getCollection("sessions").drop();
appdb.createCollection("sessions");

// Index qui sera jamais utilisé (faiblesse performance)
appdb.sessions.createIndex({ "unused_field": 1 }, { name: "idx_never_used" });
print("OK: index 'idx_never_used' créé sur sessions");

// --- 2. Base "reporting" avec grande collection ----------------------------
const repdb = db.getSiblingDB("reporting");
repdb.getCollection("metrics").drop();
repdb.createCollection("metrics");
for (let i = 0; i < 100; i++) {
  repdb.metrics.insertOne({
    _id: new ObjectId(),
    metric_name: "cpu_" + (i % 10),
    value: Math.random() * 100,
    recorded_at: new Date()
  });
}
// Collection sans validator
print("OK: collection 'metrics' créée (sans validator)");

// --- 3. User MongoDB avec SCRAM-SHA-1 (mécanisme faible) ------------------
// NB : MongoDB 6.0+ désactive SCRAM-SHA-1 par défaut mais on peut le forcer
try {
  db.getSiblingDB("admin").getUser("weak_user") && db.getSiblingDB("admin").dropUser("weak_user");
} catch(e) {}
try {
  db.getSiblingDB("admin").createUser({
    user: "weak_user",
    pwd: "weakpassword123",
    roles: [{ role: "readAnyDatabase", db: "admin" }],
    mechanisms: ["SCRAM-SHA-1"]
  });
  print("OK: user 'weak_user' créé avec SCRAM-SHA-1 (mécanisme faible)");
} catch (e) {
  print("SKIP: user SCRAM-SHA-1 non créé (MongoDB 6.0+ peut refuser) : " + e.message);
}

// --- 4. User avec rôle root (faiblesse critique) --------------------------
try {
  db.getSiblingDB("admin").getUser("admin_too_powerful") && db.getSiblingDB("admin").dropUser("admin_too_powerful");
} catch(e) {}
try {
  db.getSiblingDB("admin").createUser({
    user: "admin_too_powerful",
    pwd: "admin123",
    roles: [{ role: "root", db: "admin" }]
  });
  print("OK: user 'admin_too_powerful' avec rôle root (faiblesse sécurité)");
} catch (e) {
  print("SKIP: " + e.message);
}

// --- 5. Summary -----------------------------------------------------------
print("");
print("=== Faiblesses plantées ===");
print("1. appdb.events     — sans validator, tableau non borné (100 éléments)");
print("2. appdb.logs       — sans index TTL (croissance non bornée)");
print("3. appdb.sessions   — index 'idx_never_used' (jamais accédé)");
print("4. reporting.metrics — sans validator");
print("5. user 'weak_user' — SCRAM-SHA-1 (tentative)");
print("6. user 'admin_too_powerful' — rôle root");
print("");
print("Exécuter mg_collect.sh puis run-findings-tests.sh pour valider.");
