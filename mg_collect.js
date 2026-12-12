// =============================================================================
//  mgblitzaudit — mg_collect.js
//  Point d'entrée mongosh commun (utilisé par les deux wrappers bash/PS).
//  Ce fichier est minimal : il orchestre l'appel aux autres modules.
//  Dans le déploiement standard, mg_collect.sh charge les scripts JS
//  séparément (mg_cluster.js, mg_catalog.js, mg_stat.js, mg_security.js).
//  Ce fichier sert de référence documentaire et de smoke-test rapide.
// =============================================================================

// Smoke-test : vérifie que mongosh peut se connecter et renvoie la version
const bi = db.adminCommand({ buildInfo: 1 });
const h  = db.hello();

print(JSON.stringify({
  _family: "collect_probe",
  _collected_at: new Date().toISOString(),
  version: bi.version,
  topology: h.setName ? "replica_set" : (h.msg === "isdbgrid" ? "sharded" : "standalone"),
  set_name: h.setName || null,
  primary: h.primary || null,
  me: h.me || null,
  ok: 1
}));
