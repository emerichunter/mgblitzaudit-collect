#!/usr/bin/env bash
# =============================================================================
#  mgblitzaudit — Collecteur MongoDB v1.0  (bash)
#  Zero-Knowledge snapshot bundle — replica set + standalone + shardé
#
#  Un cluster shardé produit les mêmes fichiers que les autres topologies plus
#  sharding_snapshot.json (shards, collections shardées, chunks, jumbo,
#  balancer, version du cluster). Sur un non-shardé, ce fichier est écrit avec
#  {"_present": false, "_reason": ...} — jamais absent, jamais vide.
#
# =============================================================================
#  PRÉREQUIS
# =============================================================================
#
#  Requis :
#    * MongoDB 6.0+ (standalone, replica set, cluster shardé)
#    * mongosh (≥ 2.x) dans le PATH  OU  --docker-container pour encapsuler
#    * Utilisateur MongoDB avec les droits :
#        clusterMonitor + readAnyDatabase (sur admin)
#        (voir docs/collection-guide.md pour le grant exact minimal)
#
# =============================================================================
#  Usage:
#    ./mg_collect.sh [OPTIONS]
#
#  Options:
#    --host HOST              Hôte MongoDB (défaut: localhost)
#    --port PORT              Port MongoDB (défaut: 27017)
#    --user USER              Utilisateur MongoDB (ou export MG_USER)
#    --password PASSWORD      Mot de passe (ou export MG_PASSWORD / MG_PASS)
#    --password-file FILE     Lit le mot de passe dans FILE (préféré à argv)
#    --auth-db DATABASE       Base d'authentification (défaut: admin)
#    --output-dir DIR         Répertoire de sortie
#    --docker-container NAME  Exécuter mongosh dans ce conteneur Docker
#    --with-os                Collecter aussi les réglages OS Linux (os/os_<node>.json)
#    --no-os                  Ne pas collecter les réglages OS
#    -h, --help               Afficher cette aide
#
#  OS (L11.7) : sur un collecteur qui LIT l'hôte (pas --docker-container), la
#  conformité OS Linux (THP, swappiness, readahead, FS, NUMA, NTP, noyau) est
#  collectée automatiquement si /proc est lisible, sauf --no-os. Zéro
#  connaissance : identifiant de nœud court (SHA-256 du hostname tronqué),
#  jamais le hostname complet, jamais d'IP, jamais de secret.
#
#  Sécurité : le mot de passe n'est jamais écrit dans le bundle, le manifeste,
#  SHA256SUMS ni un nom de fichier. La chaîne de connexion transmise à mongosh
#  passe par l'environnement (pas par argv) et le manifeste ne stocke qu'une
#  référence expurgée mongodb://host:port/?authSource=... sans identifiants.
#
#  Exemples:
#    # Standalone sans auth
#    ./mg_collect.sh --host localhost --port 27017
#
#    # Avec authentification (mot de passe hors argv via fichier)
#    ./mg_collect.sh --host monserveur --port 27017 --user auditeur --password-file /run/secrets/mongo
#
#    # Via Docker (identifiants par variables d'environnement)
#    MG_USER=auditeur MG_PASS=... ./mg_collect.sh --docker-container mgblitz-test
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MG_VERSION_KIT="1.0"

# ---------------------------------------------------------------------------
# Défauts
# ---------------------------------------------------------------------------
MG_HOST="localhost"
MG_PORT=27017
MG_USER="${MG_USER:-}"
MG_PASSWORD="${MG_PASSWORD:-${MG_PASS:-}}"
MG_PASSWORD_FILE=""
MG_AUTH_DB="admin"
OUTPUT_DIR=""
DOCKER_CONTAINER=""
# L11.7 — collecte OS Linux (reglages hote) : auto si /proc est lisible (le
# collecteur local lit l'hote qui l'execute), --with-os force, --no-os coupe.
# En mode --docker-container, l'hote vu par le collecteur n'est PAS le serveur
# Mongo : la collecte OS n'est faite qu'avec --with-os explicite (constat
# documente dans docs/collection-guide.md).
WITH_OS="auto"

# ---------------------------------------------------------------------------
# Helpers d'affichage
# ---------------------------------------------------------------------------
_step() { printf "  \033[36m==> %s\033[0m\n"      "$*"; }
_ok()   { printf "  \033[32mOK   %s\033[0m\n"     "$*"; }
_warn() { printf "  \033[33mWARN %s\033[0m\n"     "$*"; }
_err()  { printf "  \033[31mERR  %s\033[0m\n"     "$*" >&2; exit 1; }
_gray() { printf "  \033[90m%s\033[0m\n"           "$*"; }

usage() {
  sed -n '/^#  Usage:/,/^[^#]/p' "$0" | sed 's/^#  \{0,2\}//'
  exit 0
}

# ---------------------------------------------------------------------------
# Parsing des arguments
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)              MG_HOST="${2:-localhost}";     shift 2 ;;
    --port)              MG_PORT="${2:-27017}";         shift 2 ;;
    --user)              MG_USER="${2:-}";              shift 2 ;;
    --password)          MG_PASSWORD="${2:-}";          shift 2 ;;
    --password-file)     MG_PASSWORD_FILE="${2:-}";     shift 2 ;;
    --auth-db)           MG_AUTH_DB="${2:-admin}";      shift 2 ;;
    --output-dir)        OUTPUT_DIR="${2:-}";           shift 2 ;;
    --docker-container)  DOCKER_CONTAINER="${2:-}";     shift 2 ;;
    --with-os)           WITH_OS="yes";                 shift ;;
    --no-os)             WITH_OS="no";                  shift ;;
    -h|--help)           usage ;;
    *)                   _err "Option inconnue: $1" ;;
  esac
done

# ---------------------------------------------------------------------------
# Identifiants
# ---------------------------------------------------------------------------
# Priorité au fichier : un mot de passe dans argv est visible via ps. La
# variable d'environnement reste acceptée pour les plateformes qui ne peuvent
# pas monter de fichier. Aucune valeur n'est jamais affichée par le collecteur.
if [[ -n "$MG_PASSWORD_FILE" ]]; then
  [[ -f "$MG_PASSWORD_FILE" ]] || _err "Fichier de mot de passe introuvable: $MG_PASSWORD_FILE"
  MG_PASSWORD="$(cat "$MG_PASSWORD_FILE")"
fi

# Référence de connexion expurgée, seule forme autorisée dans le bundle.
MG_CONN_REDACTED="mongodb://${MG_HOST}:${MG_PORT}/?authSource=${MG_AUTH_DB}"

# ---------------------------------------------------------------------------
# Wrapper mongosh
# ---------------------------------------------------------------------------
# Classe une erreur mongosh pour ne pas mentir sur la cause.
# $1 = sortie brute (stdout+stderr) de mongosh
_diagnose_mongosh_error() {
  local raw="$1"
  if grep -qiE 'ENOENT|no such file or directory' <<<"$raw"; then
    printf 'fichier JS introuvable côté exécution'
  elif grep -qiE 'Authentication failed|authentication failed|SCRAM|not authorized|Unauthorized' <<<"$raw"; then
    printf 'authentification échouée (identifiants ou droits refusés)'
  elif grep -qiE 'ECONNREFUSED|connection refused|MongoNetworkError|Server selection timed out|failed to connect|connect ECONN' <<<"$raw"; then
    printf 'connexion refusée (serveur injoignable)'
  else
    printf 'échec mongosh non classé'
  fi
}

# Exécute mongosh sans jamais exposer l'URI (donc le mot de passe) dans argv.
# L'URI et le script JS sont exportés dans l'environnement du processus ; en
# mode Docker, `docker exec -e VAR` recopie la variable sans recopier sa valeur
# dans la ligne de commande visible au ps de l'hôte.
_run_mongosh_with_uri() {
  local conn_uri="$1" js_file="$2"
  shift 2
  local extra_args=("$@")

  export MG_ZK_CONN_URI="$conn_uri"
  export MG_ZK_JS="$(cat "$js_file")"

  if [[ -n "$DOCKER_CONTAINER" ]]; then
    docker exec -e MG_ZK_CONN_URI -e MG_ZK_JS "$DOCKER_CONTAINER" \
      sh -c 'exec mongosh --quiet --norc "$MG_ZK_CONN_URI" "$@" --eval "$MG_ZK_JS"' _ \
      "${extra_args[@]}"
  else
    sh -c 'exec mongosh --quiet --norc "$MG_ZK_CONN_URI" "$@" --eval "$MG_ZK_JS"' _ \
      "${extra_args[@]}"
  fi

  unset MG_ZK_CONN_URI MG_ZK_JS
}

run_mongosh() {
  # Le fichier JS vit sur l'hôte. En mode local, mongosh le lit par --eval.
  # En mode Docker, le fichier n'existe pas dans le conteneur : on passe son
  # contenu via --eval (un seul argument, multilignes et guillemets préservés).
  local js_file="$1"
  local extra_args=("${@:2}")
  local conn_uri

  [[ -f "$js_file" ]] || _err "fichier JS introuvable sur l'hôte: $js_file"

  if [[ -n "$MG_USER" ]]; then
    conn_uri="mongodb://${MG_USER}:${MG_PASSWORD}@${MG_HOST}:${MG_PORT}/admin?authSource=${MG_AUTH_DB}"
  else
    conn_uri="mongodb://${MG_HOST}:${MG_PORT}/admin"
  fi

  _run_mongosh_with_uri "$conn_uri" "$js_file" "${extra_args[@]}"
}

run_mongosh_direct() {
  # Connexion directe (directConnection) à un nœud spécifique
  local host="$1" port="$2" js_file="$3"
  local conn_uri

  [[ -f "$js_file" ]] || _err "fichier JS introuvable sur l'hôte: $js_file"

  if [[ -n "$MG_USER" ]]; then
    conn_uri="mongodb://${MG_USER}:${MG_PASSWORD}@${host}:${port}/admin?authSource=${MG_AUTH_DB}&directConnection=true"
  else
    conn_uri="mongodb://${host}:${port}/admin?directConnection=true"
  fi

  _run_mongosh_with_uri "$conn_uri" "$js_file"
}

# ---------------------------------------------------------------------------
# Vérification des prérequis
# ---------------------------------------------------------------------------
_step "Vérification des prérequis"

if [[ -n "$DOCKER_CONTAINER" ]]; then
  if ! docker inspect "$DOCKER_CONTAINER" >/dev/null 2>&1; then
    _err "Conteneur Docker introuvable: $DOCKER_CONTAINER"
  fi
  if ! docker exec "$DOCKER_CONTAINER" mongosh --version >/dev/null 2>&1; then
    _err "mongosh introuvable dans le conteneur $DOCKER_CONTAINER"
  fi
  _ok "mongosh disponible dans $DOCKER_CONTAINER"
else
  if ! command -v mongosh >/dev/null 2>&1; then
    _err "mongosh introuvable dans le PATH — installez MongoDB Shell (https://www.mongodb.com/try/download/shell)"
  fi
  _ok "mongosh $(mongosh --version 2>&1 | head -1)"
fi

# Les modules JS doivent être présents sur l'hôte : en mode Docker ils sont
# lus puis passés par --eval, donc une absence doit être signalée tout de suite
# (et non noyée dans un fichier de sortie redirigé).
for js in mg_cluster.js mg_sharding.js mg_security.js mg_catalog.js mg_stat.js; do
  [[ -f "$SCRIPT_DIR/$js" ]] || _err "fichier JS introuvable sur l'hôte: $SCRIPT_DIR/$js"
done
_ok "modules JS présents"

# ---------------------------------------------------------------------------
# Répertoire de sortie
# ---------------------------------------------------------------------------
if [[ -z "$OUTPUT_DIR" ]]; then
  STAMP="$(date -u '+%Y%m%d_%H%M%S')"
  OUTPUT_DIR="mg_audit_MG_${STAMP}"
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
_ok "Dossier de sortie: $OUTPUT_DIR"

# ---------------------------------------------------------------------------
# Phase 1 — Topologie (db.hello())
# ---------------------------------------------------------------------------
_step "Phase 1 — Détection de la topologie"

TOPO_JS="$(mktemp --suffix=.js)"
cat > "$TOPO_JS" <<'JSEOF'
const h = db.hello();
print(JSON.stringify({
  _family: "topology_probe",
  isWritablePrimary: h.isWritablePrimary || h.ismaster || false,
  setName: h.setName || null,
  msg: h.msg || null,
  hosts: h.hosts || [],
  primary: h.primary || null,
  me: h.me || null,
  maxWireVersion: h.maxWireVersion || null
}));
JSEOF

if ! TOPO_RAW="$(run_mongosh "$TOPO_JS" 2>&1)"; then
  TOPO_ERR="$( _diagnose_mongosh_error "$TOPO_RAW" )"
  rm -f "$TOPO_JS"
  _err "Phase 1 — ${TOPO_ERR} — cible ${MG_HOST}:${MG_PORT}${DOCKER_CONTAINER:+ (conteneur $DOCKER_CONTAINER)} :: ${TOPO_RAW:0:300}"
fi
rm -f "$TOPO_JS"

if ! echo "$TOPO_RAW" | python3 -c 'import sys,json; json.load(sys.stdin)' >/dev/null 2>&1; then
  _err "Phase 1 — réponse mongosh non JSON (attendu un objet de topologie) :: ${TOPO_RAW:0:300}"
fi

# Extraire les champs de topologie
TOPO_SET_NAME="$(echo "$TOPO_RAW" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(d.get('setName') or '')" 2>/dev/null || echo "")"
TOPO_MSG="$(echo "$TOPO_RAW" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(d.get('msg') or '')" 2>/dev/null || echo "")"
TOPO_HOSTS="$(echo "$TOPO_RAW" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(' '.join(d.get('hosts') or []))" 2>/dev/null || echo "")"
TOPO_PRIMARY="$(echo "$TOPO_RAW" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(d.get('primary') or '')" 2>/dev/null || echo "")"

if [[ "$TOPO_MSG" == "isdbgrid" ]]; then
  TOPOLOGY="sharded"
  _ok "Topologie: cluster shardé (mongos)"
elif [[ -n "$TOPO_SET_NAME" ]]; then
  TOPOLOGY="replica_set"
  _ok "Topologie: replica set '$TOPO_SET_NAME' — membres: ${TOPO_HOSTS:-?}"
else
  TOPOLOGY="standalone"
  _ok "Topologie: standalone"
fi

# ---------------------------------------------------------------------------
# Phase 2 — Version MongoDB
# ---------------------------------------------------------------------------
_step "Phase 2 — Version MongoDB"

VER_JS="$(mktemp --suffix=.js)"
cat > "$VER_JS" <<'JSEOF'
const bi = db.adminCommand({buildInfo: 1});
print(JSON.stringify({
  version: bi.version,
  gitVersion: bi.gitVersion,
  modules: bi.modules || [],
  storageEngines: bi.storageEngines || [],
  allocator: bi.allocator || "",
  javascriptEngine: bi.javascriptEngine || ""
}));
JSEOF

BUILD_INFO="$(run_mongosh "$VER_JS" 2>&1)"
rm -f "$VER_JS"

MG_VERSION="$(echo "$BUILD_INFO" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(d.get('version','unknown'))" 2>/dev/null || echo "unknown")"
MG_MAJOR="$(echo "$MG_VERSION" | cut -d. -f1)"
MG_MINOR="$(echo "$MG_VERSION" | cut -d. -f2)"
IS_PERCONA="false"
if echo "$BUILD_INFO" | grep -qi "percona"; then IS_PERCONA="true"; fi

_ok "MongoDB $MG_VERSION (majeur: $MG_MAJOR)"

# Renommer le dossier de sortie avec la version réelle si AUTO
if [[ "$OUTPUT_DIR" =~ mg_audit_MG_ ]]; then
  NEW_DIR="${OUTPUT_DIR%MG_*}MG${MG_MAJOR}${MG_MINOR}_${OUTPUT_DIR##*MG_}"
  mv "$OUTPUT_DIR" "$NEW_DIR" 2>/dev/null && OUTPUT_DIR="$NEW_DIR" || true
fi

# ---------------------------------------------------------------------------
# Phase 3 — Cluster snapshot (mg_cluster.js)
# ---------------------------------------------------------------------------
_step "Phase 3 — Cluster snapshot"

run_mongosh "$SCRIPT_DIR/mg_cluster.js" > "$OUTPUT_DIR/cluster_snapshot.json" 2>&1
if grep -qE '"error"|MongoServerError|not authorized' "$OUTPUT_DIR/cluster_snapshot.json" 2>/dev/null; then
  _warn "cluster_snapshot.json contient des erreurs — vérifier les droits"
else
  _ok "cluster_snapshot.json ($(wc -c < "$OUTPUT_DIR/cluster_snapshot.json") octets)"
fi

# ---------------------------------------------------------------------------
# Phase 3b — Volet sharding (mg_sharding.js)
# ---------------------------------------------------------------------------
# Écrit toujours un document : _present=true sur mongos, _present=false motivé
# ailleurs. Toute erreur inattendue est un WARN (pas un trou silencieux).
_step "Phase 3b — Volet sharding"

run_mongosh "$SCRIPT_DIR/mg_sharding.js" > "$OUTPUT_DIR/sharding_snapshot.json" 2>&1
if grep -qE '"error"|MongoServerError|not authorized' "$OUTPUT_DIR/sharding_snapshot.json" 2>/dev/null; then
  _warn "sharding_snapshot.json contient des erreurs — vérifier les droits"
else
  _ok "sharding_snapshot.json ($(wc -c < "$OUTPUT_DIR/sharding_snapshot.json") octets)"
fi

# ---------------------------------------------------------------------------
# Phase 4 — Par nœud : serverStatus + hostInfo + paramètres
# ---------------------------------------------------------------------------
_step "Phase 4 — Métriques par nœud"

NODES_EXPECTED=()
NODES_COLLECTED=()
NODES_MISSED=()

collect_node() {
  local node_host="$1" node_port="$2" label="$3"
  local out_file="$OUTPUT_DIR/node_${node_host}_${node_port}.json"
  _gray "  Connexion directe → ${node_host}:${node_port}"

  local tmp_js
  tmp_js="$(mktemp --suffix=.js)"
  cat > "$tmp_js" <<'JSEOF'
// Collecte serverStatus + hostInfo + paramètres par nœud
const ss = db.adminCommand({serverStatus: 1});
const hi = db.adminCommand({hostInfo: 1});
const gpResult = db.adminCommand({getParameter: 1,
  authenticationMechanisms: 1,
  enableLocalhostAuthBypass: 1,
  // L11.6 — TTL : le moniteur de rétention doit être actif pour que les index
  // TTL fassent leur travail. Paramètre connu des versions supportées ; sur une
  // version qui ne le connaît pas, la clé est simplement absente (null).
  ttlMonitorEnabled: 1,
  "security.javascriptEnabled": 1
});

// Nettoyage zero-knowledge : supprimer les métriques de session applicatives
// (ss.wiredTiger.session, ss.repl.network.getmores contient des données sensibles potentielles)
// On garde les blocs métriques moteur uniquement.
//
// L11.5 : on conserve en plus les blocs WiredTiger nécessaires au diagnostic
// History Store / dhandles / fichiers ouverts / capacité. Ces blocs ne portent
// aucune donnée de ligne : uniquement des compteurs et tailles.
const safeWt = ss.wiredTiger ? {
  cache: ss.wiredTiger.cache,
  concurrentTransactions: ss.wiredTiger.concurrentTransactions || null,
  log: ss.wiredTiger.log,
  // Taille on-disk du History Store (uri statistics:file:WiredTigerHS.wt) et
  // son compteur d'activité — absent avant MongoDB 6.0, d'où le test.
  historyStorageStats: ss.wiredTiger.historyStorageStats || null,
  capacity: ss.wiredTiger.capacity || null,
  dataHandle: ss.wiredTiger["data-handle"] || null,
  connection: ss.wiredTiger.connection || null
} : null;

// Blocs calculés côté serveur pour les contrôles L11.5. On lit à l'exécution
// chaque clé avec un défaut null : une clé absente d'une version ne casse pas
// la section (elle vaut simplement null, le contrôle rend un NA motivé).
const cache = (ss.wiredTiger && ss.wiredTiger.cache) || {};
const historyStats = (ss.wiredTiger && ss.wiredTiger.historyStorageStats) || null;
const blockManager = historyStats ? historyStats["block-manager"] : null;

// Le cache WT expose une surface de surveillance calculée :
//  - dirty ratio  = tracked dirty bytes / bytes currently in the cache
//  - évictions déclenchées par les threads applicatifs (pression cache)
//  - opérations ayant expiré faute de place dans le cache
const cacheUsedBytes = cache["bytes currently in the cache"];
const cacheDirtyBytes = cache["tracked dirty bytes in the cache"];
const hasHistoryStoreSize = blockManager &&
  typeof blockManager["file size in bytes"] === "number";
const wiredTigerExtras = {
  // History Store : taille on-disk (fichier WiredTigerHS.wt) et empreinte en
  // cache. `history_store_on_disk_bytes` provient de block-manager ; le
  // compteur de cache est exposé par wiredTiger.cache.
  history_store_on_disk_bytes: hasHistoryStoreSize
    ? blockManager["file size in bytes"] : null,
  history_store_cache_bytes:
    cache["bytes belonging to the history store table in the cache"] !== undefined
      ? cache["bytes belonging to the history store table in the cache"] : null,
  history_store_pages_requested: cache["pages requested from the history store"],
  history_store_table_on_disk_size: cache["history store table on-disk size"],
  // Dirty ratio : octets sales / octets en cache.
  dirty_bytes: cacheDirtyBytes,
  used_bytes: cacheUsedBytes,
  maximum_bytes_configured: cache["maximum bytes configured"],
  dirty_ratio: (typeof cacheDirtyBytes === "number" &&
    typeof cacheUsedBytes === "number" && cacheUsedBytes > 0)
    ? cacheDirtyBytes / cacheUsedBytes : null,
  // Évictions déclenchées par les threads applicatifs (pression cache) : un
  // compteur qui monte signale que le cache est trop petit pour le working set.
  application_eviction_attempts:
    cache["page evict attempts by application threads"] !== undefined
      ? cache["page evict attempts by application threads"] : null,
  application_modified_eviction_attempts:
    cache["modified page evict attempts by application threads"] !== undefined
      ? cache["modified page evict attempts by application threads"] : null,
  application_thread_evict_time_usecs:
    cache["application thread time evicting (usecs)"] !== undefined
      ? cache["application thread time evicting (usecs)"] : null,
  // Opérations expirées faute de place dans le cache (signal fort).
  operations_timed_out_waiting_for_space_in_cache:
    cache["operations timed out waiting for space in cache"] !== undefined
      ? cache["operations timed out waiting for space in cache"] : null,
  // Fichiers ouverts et dhandles actifs.
  files_currently_open: (ss.wiredTiger && ss.wiredTiger.connection &&
    ss.wiredTiger.connection["files currently open"] !== undefined)
      ? ss.wiredTiger.connection["files currently open"] : null,
  dhandles_removed_from_hash_list: (ss.wiredTiger &&
    ss.wiredTiger["data-handle"] &&
    ss.wiredTiger["data-handle"]["connection sweep dhandles removed from hash list"] !== undefined)
      ? ss.wiredTiger["data-handle"]["connection sweep dhandles removed from hash list"] : null,
  dhandles_closed: (ss.wiredTiger && ss.wiredTiger["data-handle"] &&
    ss.wiredTiger["data-handle"]["connection sweep dhandles closed"] !== undefined)
      ? ss.wiredTiger["data-handle"]["connection sweep dhandles closed"] : null
};

// Tickets : MongoDB 8.x les expose sous queues.execution{read,write} ;
// les versions antérieures sous wiredTiger.concurrentTransactions.
// On sonde à l'exécution au lieu de coder une version en dur. L11.5 ajoute la
// file d'attente (queueLength) et le temps passé en file (totalTimeQueuedMicros)
// des files normales et exemptées : c'est le vrai signal de congestion des
// tickets (available=0 seul peut être un état transitoire sain).
function ticketQueueStats(branch) {
  if (!branch) return null;
  const normal = branch.normalPriority || null;
  const exempt = branch.exempt || null;
  return {
    available: branch.available !== undefined ? branch.available : null,
    out: branch.out !== undefined ? branch.out : null,
    totalTickets: branch.totalTickets !== undefined ? branch.totalTickets : null,
    queueLength: normal && normal.queueLength !== undefined ? normal.queueLength : null,
    totalTimeQueuedMicros:
      normal && normal.totalTimeQueuedMicros !== undefined ? normal.totalTimeQueuedMicros : null,
    exemptQueueLength: exempt && exempt.queueLength !== undefined ? exempt.queueLength : null,
    exemptTotalTimeQueuedMicros:
      exempt && exempt.totalTimeQueuedMicros !== undefined ? exempt.totalTimeQueuedMicros : null
  };
}
const execQ = ss.queues && ss.queues.execution ? ss.queues.execution : null;
const tickets = execQ ? {
  source: "queues.execution",
  read: ticketQueueStats(execQ.read),
  write: ticketQueueStats(execQ.write)
} : (ss.wiredTiger && ss.wiredTiger.concurrentTransactions ? {
  source: "wiredTiger.concurrentTransactions",
  read: ss.wiredTiger.concurrentTransactions.read,
  write: ss.wiredTiger.concurrentTransactions.write
} : null);

// G14 — Sauvegardes (configuration serveur uniquement). getCmdLineOpts renvoie
// la configuration effective ; on ne retient QUE trois clés de stockage
// (journalisation, dbPath, rétention oplog) : le reste (keyFile, TLS, etc.) est
// volontairement écarté (zero-knowledge). Aucun log d'outil de sauvegarde.
// `collected: false` si la commande est refusée (droits) — le rapport rend alors NA.
let backupConfig = { collected: false };
try {
  const clo = db.adminCommand({getCmdLineOpts: 1});
  if (clo && clo.ok === 1) {
    const st = (clo.parsed && clo.parsed.storage) || {};
    backupConfig = {
      collected: true,
      // undefined -> null : option absente du fichier = valeur par défaut du serveur.
      journal_enabled: (st.journal && st.journal.enabled !== undefined)
        ? st.journal.enabled : null,
      db_path: st.dbPath !== undefined ? st.dbPath : null,
      oplog_min_retention_hours: st.oplogMinRetentionHours !== undefined
        ? st.oplogMinRetentionHours : null,
      engine: st.engine !== undefined ? st.engine : null
    };
  }
} catch (e) { /* droits insuffisants : collected reste false */ }

print(JSON.stringify({
  _family: "node_snapshot",
  _collected_at: new Date().toISOString(),
  host: ss.host,
  version: ss.version,
  uptime: ss.uptime,
  uptimeEstimate: ss.uptimeEstimate,
  localTime: ss.localTime,
  connections: ss.connections,
  queues: ss.queues || null,
  globalLock: ss.globalLock,
  locks: ss.locks,
  wiredTiger: safeWt,
  wiredTigerExtras: wiredTigerExtras,
  flowControl: ss.flowControl || null,
  tickets: tickets,
  storageEngine: ss.storageEngine,
  mem: ss.mem,
  repl: ss.repl ? {
    setName: ss.repl.setName,
    isWritablePrimary: ss.repl.isWritablePrimary,
    secondary: ss.repl.secondary,
    primary: ss.repl.primary,
    me: ss.repl.me,
    electionId: ss.repl.electionId
  } : null,
  metrics_commands: ss.metrics ? {
    createIndexes: ss.metrics.commands ? ss.metrics.commands.createIndexes : null
  } : null,
  asserts: ss.asserts,
  opcounters: ss.opcounters,
  hostInfo: {
    system: hi.system,
    os: hi.os,
    extra: {
      cpuAddrSize: hi.extra ? hi.extra.cpuAddrSize : null,
      numCores: hi.extra ? hi.extra.numCores : null,
      pageSize: hi.extra ? hi.extra.pageSize : null
    }
  },
  // L11.6 — TTL monitor (drapeau normalisé ; null si la version ne l'expose pas).
  ttl_monitor_enabled: gpResult.ttlMonitorEnabled !== undefined
    ? gpResult.ttlMonitorEnabled : null,
  backup_config: backupConfig,
  parameters: gpResult
}));
JSEOF

  local raw
  if raw="$(run_mongosh_direct "$node_host" "$node_port" "$tmp_js" 2>&1)"; then
    echo "$raw" > "$out_file"
    if grep -qE '"error"|MongoServerError|not authorized' "$out_file" 2>/dev/null; then
      _warn "node_${node_host}_${node_port}.json — erreurs dedans"
      NODES_MISSED+=("${node_host}:${node_port}")
    else
      _ok "node_${node_host}_${node_port}.json ($(wc -c < "$out_file") octets)"
      NODES_COLLECTED+=("${node_host}:${node_port}")
    fi
  else
    local node_err
    node_err="$( _diagnose_mongosh_error "$raw" )"
    printf '{"_family":"node_snapshot","_present":false,"_reason":"connexion impossible","host":"%s","port":%s}\n' \
      "$node_host" "$node_port" > "$out_file"
    _warn "NŒUD NON JOINT: ${node_host}:${node_port} — ${node_err} — ${raw:0:160}"
    NODES_MISSED+=("${node_host}:${node_port}")
  fi
  rm -f "$tmp_js"
}

# Nœud principal
collect_node "$MG_HOST" "$MG_PORT" "primary"
NODES_EXPECTED+=("${MG_HOST}:${MG_PORT}")

# Pour un replica set, collecter chaque membre déclaré dans rs.status
if [[ "$TOPOLOGY" == "replica_set" ]] && [[ -n "$TOPO_HOSTS" ]]; then
  for member in $TOPO_HOSTS; do
    h="${member%:*}"
    p="${member#*:}"
    # Éviter le doublon avec le nœud primaire
    if [[ "${h}:${p}" != "${MG_HOST}:${MG_PORT}" ]]; then
      NODES_EXPECTED+=("${h}:${p}")
      collect_node "$h" "$p" "member"
    fi
  done
fi

# ---------------------------------------------------------------------------
# Phase 5 — Sécurité (mg_security.js)
# ---------------------------------------------------------------------------
_step "Phase 5 — Snapshot sécurité"

run_mongosh "$SCRIPT_DIR/mg_security.js" > "$OUTPUT_DIR/security_snapshot.json" 2>&1
if grep -qE 'MongoServerError|not authorized|Error:' "$OUTPUT_DIR/security_snapshot.json" 2>/dev/null; then
  _warn "security_snapshot.json contient des erreurs"
else
  # Vérification zero-knowledge : aucun bloc credentials brut
  if grep -qE '"storedKey"|"serverKey"|"salt"[[:space:]]*:|"iterationCount"' "$OUTPUT_DIR/security_snapshot.json" 2>/dev/null; then
    _warn "ALERTE zero-knowledge: bloc credentials détecté dans security_snapshot.json"
  else
    _ok "security_snapshot.json — zero-knowledge OK ($(wc -c < "$OUTPUT_DIR/security_snapshot.json") octets)"
  fi
fi

# ---------------------------------------------------------------------------
# Phase 6 — Par base : catalog + stat (mg_catalog.js, mg_stat.js)
# ---------------------------------------------------------------------------
_step "Phase 6 — Catalog et statistiques par base"

DBS_JS="$(mktemp --suffix=.js)"
cat > "$DBS_JS" <<'JSEOF'
const dbs = db.adminCommand({listDatabases: 1, nameOnly: true});
const names = dbs.databases
  .map(d => d.name)
  .filter(n => !['local','config'].includes(n));
print(JSON.stringify(names));
JSEOF

DBS_JSON="$(run_mongosh "$DBS_JS" 2>&1)"
rm -f "$DBS_JS"

DATABASES=()
while IFS= read -r dbname; do
  DATABASES+=("$dbname")
done < <(echo "$DBS_JSON" | python3 -c "import sys,json; [print(d) for d in json.loads(sys.stdin.read())]" 2>/dev/null || echo "")

if [[ ${#DATABASES[@]} -eq 0 ]]; then
  _warn "Aucune base utilisateur trouvée (ou droits insuffisants)"
  DATABASES=("admin")
fi

_ok "Bases à collecter: ${DATABASES[*]}"

for dbname in "${DATABASES[@]}"; do
  _gray "  Base: $dbname"

  # Catalog
  CATALOG_JS="$(mktemp --suffix=.js)"
  export MG_DBNAME="$dbname"
  sed "s/__DBNAME__/${dbname}/g" "$SCRIPT_DIR/mg_catalog.js" > "$CATALOG_JS"
  if run_mongosh "$CATALOG_JS" > "$OUTPUT_DIR/catalog_db_${dbname}.json" 2>&1; then
    _ok "  catalog_db_${dbname}.json ($(wc -c < "$OUTPUT_DIR/catalog_db_${dbname}.json") octets)"
  else
    _warn "  catalog_db_${dbname}.json — erreur lors de la collecte"
  fi
  rm -f "$CATALOG_JS"

  # Stat
  STAT_JS="$(mktemp --suffix=.js)"
  sed "s/__DBNAME__/${dbname}/g" "$SCRIPT_DIR/mg_stat.js" > "$STAT_JS"
  if run_mongosh "$STAT_JS" > "$OUTPUT_DIR/stat_db_${dbname}.json" 2>&1; then
    _ok "  stat_db_${dbname}.json ($(wc -c < "$OUTPUT_DIR/stat_db_${dbname}.json") octets)"
  else
    _warn "  stat_db_${dbname}.json — erreur lors de la collecte"
  fi
  rm -f "$STAT_JS"

  # Digest de profilage produit par le seed (lecture seule de blitz_seed_meta).
  # Le collecteur ne lit jamais system.profile : la preuve a été calculée et
  # stockée par le seed, puis le profiler a été remis à 0 côté client.
  SEED_DIGEST_JS="$(mktemp --suffix=.js)"
  cat > "$SEED_DIGEST_JS" <<'JSEOF'
const targetDb = db.getSiblingDB("__DBNAME__");
let payload;
try {
  const infos = targetDb.getCollectionInfos({ name: "blitz_seed_meta" });
  if (!infos || infos.length === 0) {
    payload = {
      _present: false,
      _reason: "collection blitz_seed_meta absente (seed non joué ?)"
    };
  } else {
    const doc = targetDb.getCollection("blitz_seed_meta").findOne(
      { _id: "profile_digest" },
      { _id: 0, profile_digest: 1 }
    );
    if (!doc || !Array.isArray(doc.profile_digest)) {
      payload = {
        _present: false,
        _reason: "champ profile_digest absent de blitz_seed_meta"
      };
    } else {
      payload = doc.profile_digest;
    }
  }
} catch (e) {
  // Message fixe : ne jamais laisser fuiter une chaîne de connexion ou un
  // détail sensible dans le bundle.
  payload = {
    _present: false,
    _reason: "lecture de blitz_seed_meta impossible (droits ou erreur)"
  };
}
print(JSON.stringify(payload));
JSEOF
  SEED_DIGEST_FILE="$(mktemp)"
  if sed "s/__DBNAME__/${dbname}/g" "$SEED_DIGEST_JS" > "${SEED_DIGEST_JS}.db" \
     && run_mongosh "${SEED_DIGEST_JS}.db" > "$SEED_DIGEST_FILE" 2>/dev/null; then
    python3 - "$OUTPUT_DIR/stat_db_${dbname}.json" "$SEED_DIGEST_FILE" <<'PY'
import json
import sys

stat_path, digest_path = sys.argv[1], sys.argv[2]
try:
    with open(stat_path, encoding="utf-8-sig") as handle:
        stat = json.load(handle)
except (OSError, ValueError):
    sys.exit(0)
try:
    with open(digest_path, encoding="utf-8-sig") as handle:
        digest = json.load(handle)
except (OSError, ValueError):
    digest = {"_present": False, "_reason": "digest du seed illisible"}
stat["seed_profile_digest"] = digest
with open(stat_path, "w", encoding="utf-8") as handle:
    json.dump(stat, handle, indent=2)
PY
  else
    python3 - "$OUTPUT_DIR/stat_db_${dbname}.json" <<'PY'
import json
import sys

stat_path = sys.argv[1]
try:
    with open(stat_path, encoding="utf-8-sig") as handle:
        stat = json.load(handle)
except (OSError, ValueError):
    sys.exit(0)
stat["seed_profile_digest"] = {
    "_present": False,
    "_reason": "lecture de blitz_seed_meta impossible"
}
with open(stat_path, "w", encoding="utf-8") as handle:
    json.dump(stat, handle, indent=2)
PY
  fi
  rm -f "$SEED_DIGEST_JS" "${SEED_DIGEST_JS}.db" "$SEED_DIGEST_FILE"
done

# ---------------------------------------------------------------------------
# Phase 6b — Conformité OS Linux (L11.7)
# ---------------------------------------------------------------------------
# Jamais bloquant : une source illisible produit des clés null motivées côté
# fichier, et un échec du script OS n'empêche pas la collecte Mongo de se
# terminer. La phase est conditionnée par `if`/`elif` (liaison shell) et pas
# par le statut d'une affectation précédente.
OS_COLLECTED="false"
OS_SKIP_REASON=""
if [[ "$WITH_OS" == "no" ]]; then
  OS_SKIP_REASON="désactivée (--no-os)"
elif [[ ! -r /proc/sys/kernel/osrelease ]]; then
  OS_SKIP_REASON="/proc non lisible sur la machine du collecteur"
elif [[ -n "$DOCKER_CONTAINER" && "$WITH_OS" != "yes" ]]; then
  OS_SKIP_REASON="mode --docker-container : l'hôte du collecteur n'est pas le serveur Mongo (relancer avec --with-os pour assumer cette mesure)"
elif [[ -f "$SCRIPT_DIR/mg_os_collect.sh" ]]; then
  _step "Phase 6b — Conformité OS Linux"
  if bash "$SCRIPT_DIR/mg_os_collect.sh" --bundle "$OUTPUT_DIR" --data-dir "$OUTPUT_DIR" >/dev/null 2>&1; then
    OS_FILE_COUNT="$(find "$OUTPUT_DIR/os" -maxdepth 1 -name 'os_*.json' | wc -l)"
    if [[ "$OS_FILE_COUNT" -ge 1 ]]; then
      OS_COLLECTED="true"
      _ok "os/ : ${OS_FILE_COUNT} fichier(s) de conformité OS"
    else
      OS_SKIP_REASON="mg_os_collect.sh a terminé sans écrire os/os_*.json"
    fi
  else
    OS_SKIP_REASON="échec du collecteur OS (mg_os_collect.sh) — voir sa sortie directe"
  fi
else
  OS_SKIP_REASON="mg_os_collect.sh introuvable à côté du collecteur"
fi
if [[ "$OS_COLLECTED" != "true" ]]; then
  _warn "OS non collecté : $OS_SKIP_REASON"
fi

# ---------------------------------------------------------------------------
# Phase 7 — SHA256SUMS
# ---------------------------------------------------------------------------
_step "Phase 7 — Empreintes SHA-256"

(
  cd "$OUTPUT_DIR"
  # Tous les JSON du bundle, dossier os/ (L11.7) inclus : find récursif.
  find . -type f -name '*.json' | LC_ALL=C sort | while read -r f; do
    sha256sum "$f"
  done > SHA256SUMS
)
_ok "SHA256SUMS ($(wc -l < "$OUTPUT_DIR/SHA256SUMS") fichiers)"

# ---------------------------------------------------------------------------
# Phase 8 — manifest.json (EN DERNIER)
# ---------------------------------------------------------------------------
_step "Phase 8 — manifest.json (écriture finale)"

# Compiler la liste des fichiers
FILES_JSON="$(python3 - "$OUTPUT_DIR" <<'PY'
import os, json, hashlib, sys
bundle = sys.argv[1]
paths = []
def _walk(root, prefix=""):
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        rel = f"{prefix}{name}"
        if os.path.isdir(p) and not os.path.islink(p):
            _walk(p, rel + "/")
            continue
        if not os.path.isfile(p) or rel == "manifest.json":
            continue
        paths.append(rel)
_walk(bundle)
files = []
for rel in paths:
    p = os.path.join(bundle, rel)
    size = os.path.getsize(p)
    with open(p, "rb") as fh:
        sha = hashlib.sha256(fh.read()).hexdigest()
    mtime = os.path.getmtime(p)
    import datetime
    ts = datetime.datetime.fromtimestamp(
        mtime, datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    files.append({"name": rel, "size_bytes": size, "modified": ts, "sha256": sha})
print(json.dumps(files, indent=2))
PY
)"

# Nœuds attendus vs collectés
NODES_EXP_JSON="$(python3 -c "import json,sys; print(json.dumps(sys.argv[1:]))" "${NODES_EXPECTED[@]}" 2>/dev/null || echo "[]")"
NODES_COLL_JSON="$(python3 -c "import json,sys; print(json.dumps(sys.argv[1:]))" "${NODES_COLLECTED[@]}" 2>/dev/null || echo "[]")"
DBS_JSON_ARR="$(python3 -c "import json,sys; print(json.dumps(sys.argv[1:]))" "${DATABASES[@]}" 2>/dev/null || echo "[]")"

GENERATED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# Famille OS (L11.7) : déclarée dans le manifeste. Absente -> _present:false
# motivé (jamais un chemin silencieux). Le fichier os/os_<node>.json reste la
# source de vérité des contrôles.
if [[ "$OS_COLLECTED" == "true" ]]; then
  OS_MANIFEST_JSON="$(python3 - "$OUTPUT_DIR" <<'PY'
import glob, json, os, sys
bundle = sys.argv[1]
files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(bundle, "os", "os_*.json")))
print(json.dumps({"_present": True, "files": ["os/" + name for name in files]}))
PY
)"
else
  OS_MANIFEST_JSON="$(python3 -c \
    'import json,sys; print(json.dumps({"_present": False, "_reason": sys.argv[1]}))' \
    "$OS_SKIP_REASON")"
fi

cat > "$OUTPUT_DIR/manifest.json" <<MANIFEST
{
  "mgblitz_version": "${MG_VERSION_KIT}",
  "generated_at": "${GENERATED_AT}",
  "mongodb_version": "${MG_VERSION}",
  "major_version": ${MG_MAJOR},
  "minor_version": ${MG_MINOR},
  "is_percona": ${IS_PERCONA},
  "topology": "${TOPOLOGY}",
  "set_name": "${TOPO_SET_NAME}",
  "connection_ref": "${MG_CONN_REDACTED}",
  "nodes_expected": ${NODES_EXP_JSON},
  "nodes_collected": ${NODES_COLL_JSON},
  "shards": [],
  "databases": ${DBS_JSON_ARR},
  "os": ${OS_MANIFEST_JSON},
  "files": ${FILES_JSON}
}
MANIFEST

_ok "manifest.json écrit en dernier ✓"

# ---------------------------------------------------------------------------
# Résumé et gates
# ---------------------------------------------------------------------------
echo ""
_step "Résumé de la collecte"
_gray "  Topologie       : $TOPOLOGY"
_gray "  Version         : $MG_VERSION"
_gray "  Nœuds attendus  : ${#NODES_EXPECTED[@]}"
_gray "  Nœuds collectés : ${#NODES_COLLECTED[@]}"
_gray "  Bases           : ${#DATABASES[@]}"
_gray "  OS (L11.7)      : $([[ "$OS_COLLECTED" == "true" ]] && echo "collecté (os/)" || echo "non collecté — $OS_SKIP_REASON")"
_gray "  Bundle          : $OUTPUT_DIR"

# Gate : nœuds manquants → WARN (pas un trou silencieux)
if [[ ${#NODES_MISSED[@]} -gt 0 ]]; then
  for missed in "${NODES_MISSED[@]}"; do
    _warn "NŒUD ATTENDU NON JOINT: $missed"
  done
  echo ""
  _warn "Collecte partielle — $(( ${#NODES_EXPECTED[@]} - ${#NODES_COLLECTED[@]} )) nœud(s) manqué(s)"
  exit 0
fi

echo ""
_ok "Collecte terminée — exit 0, 0 WARN"
