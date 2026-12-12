// =============================================================================
//  mgblitzaudit — mg_security.js
//  Sécurité : users (TYPE de hash UNIQUEMENT), roles, getCmdLineOpts filtré,
//             TLS, bindIp
//  Exécuté par mg_collect.sh via mongosh --quiet --norc sur admin
// =============================================================================

const result = {
  _family: "security_snapshot",
  _collected_at: new Date().toISOString(),
  auth_enabled: null,
  authentication_mechanisms: null,
  users: [],
  roles: [],
  tls: null,
  bind_ip: null,
  audit_log: null,
  encryption_at_rest: null,
  javascript_enabled: null,
  localhost_auth_bypass: null,
  cmd_line_opts_filtered: null
};

// --- 1. getCmdLineOpts (filtré — aucune chaîne de connexion) ----------------
try {
  const opts = db.adminCommand({ getCmdLineOpts: 1 });
  const parsed = opts.parsed || {};
  const net = parsed.net || {};
  const security = parsed.security || {};
  const auditLog = parsed.auditLog || null;
  const storage = parsed.storage || {};
  const setParam = parsed.setParameter || {};

  result.auth_enabled = !!(security.authorization && security.authorization !== "disabled");
  result.tls = {
    mode: net.tls ? (net.tls.mode || null) : (net.ssl ? (net.ssl.mode || null) : "not_configured"),
    // Noms de fichiers (structure, pas le contenu)
    certificateKeyFile_present: !!(net.tls && net.tls.certificateKeyFile) || !!(net.ssl && net.ssl.PEMKeyFile),
    CAFile_present: !!(net.tls && net.tls.CAFile) || !!(net.ssl && net.ssl.CAFile),
    allowInvalidCertificates: net.tls ? (net.tls.allowInvalidCertificates || false) : false,
    allowInvalidHostnames: net.tls ? (net.tls.allowInvalidHostnames || false) : false
  };
  result.bind_ip = {
    bindIp: net.bindIp || null,
    bindIpAll: net.bindIpAll || false
  };
  result.audit_log = auditLog ? {
    destination: auditLog.destination || null,
    format: auditLog.format || null,
    path_present: !!(auditLog.path),
    filter_present: !!(auditLog.filter)
  } : { _present: false, _reason: "auditLog non configuré (Enterprise/Percona requis)" };

  result.encryption_at_rest = security.enableEncryption
    ? { enabled: true, keyFile_present: !!(security.encryptionKeyFile) }
    : { enabled: false };

  // Options de ligne de commande filtrées (uniquement le moteur et les flags importants)
  result.cmd_line_opts_filtered = {
    // On ne garde QUE les options non sensibles
    argv_count: (opts.argv || []).length,
    storage_engine: storage.engine || "wiredTiger",
    wiredTiger_cache_gb: storage.wiredTiger && storage.wiredTiger.engineConfig
      ? (storage.wiredTiger.engineConfig.cacheSizeGB || null)
      : null,
    journaling_enabled: !(storage.journal && storage.journal.enabled === false),
    // NE PAS inclure : mots de passe, tokens, chaînes de connexion, keyFile path/content
    _zk_note: "argv filtré — seuls les flags moteur inclus"
  };

} catch (e) {
  result.cmd_line_opts_filtered = { _present: false, _reason: e.message };
  result.auth_enabled = null;
}

// --- 2. getParameter : mécanismes d'auth, JS, bypass ----------------------
try {
  const gp = db.adminCommand({
    getParameter: 1,
    authenticationMechanisms: 1,
    enableLocalhostAuthBypass: 1
  });
  result.authentication_mechanisms = gp.authenticationMechanisms || [];
  result.localhost_auth_bypass = gp.enableLocalhostAuthBypass !== undefined
    ? gp.enableLocalhostAuthBypass
    : null;
} catch (e) {
  result.authentication_mechanisms = { _present: false, _reason: e.message };
}

// getParameter javascriptEnabled séparé (pas disponible avant 7.0 parfois)
try {
  const gp2 = db.adminCommand({ getParameter: 1, "security.javascriptEnabled": 1 });
  result.javascript_enabled = gp2["security.javascriptEnabled"] !== undefined
    ? gp2["security.javascriptEnabled"]
    : null;
} catch (e) {
  result.javascript_enabled = null;
}

// --- 3. Utilisateurs — TYPE de credentials UNIQUEMENT ----------------------
// RÈGLE ZERO-KNOWLEDGE : storedKey, serverKey, salt, iterationCount
// sont SUPPRIMÉS. On ne conserve que le type de mécanisme.
const CRED_TYPE_MAP = {
  "SCRAM-SHA-256": "SCRAM-SHA-256",
  "SCRAM-SHA-1": "SCRAM-SHA-1_WEAK",
  "MONGODB-CR": "MONGODB-CR_VERY_WEAK",
  "external": "EXTERNAL",
  "x509": "X509",
  "LDAP": "LDAP"
};

const sanitizeCredentials = (credentials) => {
  if (!credentials || typeof credentials !== "object") return { _present: false };
  const types = [];
  for (const [mechName] of Object.entries(credentials)) {
    if (mechName === "$db") continue;
    types.push(CRED_TYPE_MAP[mechName] || "OTHER");
  }
  return types.length > 0 ? { credential_types: types } : { credential_types: ["NONE"] };
};

try {
  // Collecter les users de toutes les bases
  const allDbs = db.adminCommand({ listDatabases: 1, nameOnly: true });
  const dbNames = (allDbs.databases || []).map(d => d.name);

  for (const dbName of dbNames) {
    try {
      const ui = db.getSiblingDB(dbName).getUsers();
      for (const u of (ui.users || ui || [])) {
        result.users.push({
          user: u.user,
          db: u.db || dbName,
          roles: (u.roles || []).map(r => ({ role: r.role, db: r.db })),
          // ZERO-KNOWLEDGE: on remplace credentials par le type uniquement
          credential_types: sanitizeCredentials(u.credentials),
          customData_present: !!(u.customData && Object.keys(u.customData).length > 0),
          mechanisms: u.mechanisms || []
        });
      }
    } catch (e) {
      // Base sans droits — noter sans bloquer
      result.users.push({
        _error_db: dbName,
        _reason: e.message
      });
    }
  }
} catch (e) {
  result.users = [{ _present: false, _reason: e.message }];
}

// --- 4. Rôles personnalisés (hors built-in) --------------------------------
try {
  const rolesResult = db.getRoles({ showBuiltinRoles: false });
  result.roles = (rolesResult.roles || rolesResult || []).map(r => ({
    role: r.role,
    db: r.db,
    isBuiltin: r.isBuiltin || false,
    inheritedRoles: (r.inheritedRoles || []).map(ir => ({ role: ir.role, db: ir.db })),
    // Actions : structure uniquement, pas les ressources spécifiques
    privileges_count: (r.privileges || []).length,
    has_any_resource: (r.privileges || []).some(p =>
      p.resource && (p.resource.anyResource === true || p.resource.db === "")
    ),
    has_anyAction: (r.privileges || []).some(p =>
      (p.actions || []).includes("anyAction")
    )
  }));
} catch (e) {
  result.roles = [{ _present: false, _reason: e.message }];
}

print(JSON.stringify(result, null, 2));
