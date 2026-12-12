// =============================================================================
//  mgblitzaudit — mg_cluster.js
//  Topologie du cluster : rs.status/conf, sh.status, oplog, defaultRWConcern
//  Exécuté par mg_collect.sh via mongosh --quiet --norc
// =============================================================================

const result = {
  _family: "cluster_snapshot",
  _collected_at: new Date().toISOString(),
  topology: null,
  hello: null,
  rs_status: null,
  rs_conf: null,
  replication_info: null,
  default_rw_concern: null,
  sharding: { present: false, _reason: "non shardé ou non détecté" },
  oplog: null
};

// --- 1. db.hello() — détection topologie -----------------------------------
try {
  const h = db.hello();
  result.hello = {
    isWritablePrimary: h.isWritablePrimary || h.ismaster || false,
    maxWireVersion: h.maxWireVersion,
    setName: h.setName || null,
    msg: h.msg || null,
    hosts: h.hosts || [],
    primary: h.primary || null,
    me: h.me || null,
    setVersion: h.setVersion || null,
    electionId: h.electionId ? h.electionId.toString() : null
  };
  if (h.msg === "isdbgrid") {
    result.topology = "sharded";
  } else if (h.setName) {
    result.topology = "replica_set";
  } else {
    result.topology = "standalone";
  }
} catch (e) {
  result.hello = { error: e.message };
  result.topology = "unknown";
}

// --- 2. rs.status() — santé du replica set ---------------------------------
if (result.topology === "replica_set" || result.topology === "unknown") {
  try {
    const rss = rs.status();
    result.rs_status = {
      set: rss.set,
      date: rss.date,
      myState: rss.myState,
      term: rss.term,
      heartbeatIntervalMillis: rss.heartbeatIntervalMillis,
      members: (rss.members || []).map(m => ({
        id: m._id,
        name: m.name,
        health: m.health,
        state: m.state,
        stateStr: m.stateStr,
        uptime: m.uptime,
        optimeDate: m.optimeDate,
        lastHeartbeatMessage: m.lastHeartbeatMessage || "",
        syncSourceHost: m.syncSourceHost || "",
        syncSourceId: m.syncSourceId,
        pingMs: m.pingMs,
        lastStableRecoveryTimestamp: m.lastStableRecoveryTimestamp,
        configVersion: m.configVersion,
        configTerm: m.configTerm
      }))
    };
    if (result.topology === "unknown") result.topology = "replica_set";
  } catch (e) {
    // Pas un replica set, ou droits insuffisants
    result.rs_status = { _present: false, _reason: e.message };
  }
}

// --- 3. rs.conf() — configuration du replica set --------------------------
if (result.topology === "replica_set") {
  try {
    const rsc = rs.conf();
    result.rs_conf = {
      _id: rsc._id,
      version: rsc.version,
      term: rsc.term,
      members: (rsc.members || []).map(m => ({
        id: m._id,
        host: m.host,
        arbiterOnly: m.arbiterOnly || false,
        buildIndexes: m.buildIndexes !== false,
        hidden: m.hidden || false,
        priority: m.priority,
        votes: m.votes,
        slaveDelay: m.slaveDelay || m.secondaryDelaySecs || 0,
        tags: m.tags || {}
      })),
      settings: {
        chainingAllowed: rsc.settings ? rsc.settings.chainingAllowed : null,
        heartbeatIntervalMillis: rsc.settings ? rsc.settings.heartbeatIntervalMillis : null,
        heartbeatTimeoutSecs: rsc.settings ? rsc.settings.heartbeatTimeoutSecs : null,
        electionTimeoutMillis: rsc.settings ? rsc.settings.electionTimeoutMillis : null,
        catchUpTimeoutMillis: rsc.settings ? rsc.settings.catchUpTimeoutMillis : null,
        getLastErrorModes: rsc.settings ? (rsc.settings.getLastErrorModes || {}) : {},
        getLastErrorDefaults: rsc.settings ? (rsc.settings.getLastErrorDefaults || {}) : {}
      }
    };
  } catch (e) {
    result.rs_conf = { _present: false, _reason: e.message };
  }
}

// --- 4. Informations d'oplog -----------------------------------------------
try {
  const repInfo = db.getReplicationInfo();
  result.oplog = {
    configured_size_mb: repInfo.logSizeMB,
    log_length_start_to_end: repInfo.timeDiff,
    log_length_start_to_end_hours: repInfo.timeDiffHours,
    tFirst: repInfo.tFirst,
    tLast: repInfo.tLast,
    now: repInfo.now,
    _note: "fenêtre instantanée — peut varier fortement selon le débit d'écriture"
  };
} catch (e) {
  result.oplog = { _present: false, _reason: e.message };
}

// --- 5. defaultRWConcern ---------------------------------------------------
try {
  const rwc = db.adminCommand({ getDefaultRWConcern: 1 });
  result.default_rw_concern = {
    defaultWriteConcern: rwc.defaultWriteConcern,
    defaultReadConcern: rwc.defaultReadConcern,
    updateOpTime: rwc.updateOpTime,
    updateWallClockTime: rwc.updateWallClockTime,
    localUpdateWallClockTime: rwc.localUpdateWallClockTime
  };
} catch (e) {
  result.default_rw_concern = { _present: false, _reason: e.message };
}

// --- 6. sh.status() — cluster shardé (si mongos) -------------------------
if (result.topology === "sharded") {
  try {
    // sh.status() est verbeux ; on le capture de façon structurée
    const balancerState = sh.getBalancerState();
    const balancerStatus = db.adminCommand({ balancerStatus: 1 });

    // Config.shards
    const shardsArr = db.getSiblingDB("config").shards.find({}).toArray().map(s => ({
      id: s._id,
      host: s.host,
      state: s.state
    }));

    // Config.databases shardées
    const shardedDbs = db.getSiblingDB("config").databases.find({}).toArray().map(d => ({
      id: d._id,
      primary: d.primary,
      partitioned: d.partitioned || false
    }));

    // Chunks par shard (agrégat)
    const chunksByShard = db.getSiblingDB("config").chunks.aggregate([
      { $group: { _id: "$shard", count: { $sum: 1 }, jumbo: { $sum: { $cond: ["$jumbo", 1, 0] } } } },
      { $sort: { count: -1 } }
    ]).toArray();

    result.sharding = {
      present: true,
      balancer_enabled: balancerState,
      balancer_running: balancerStatus.mode === "full",
      shards: shardsArr,
      sharded_databases: shardedDbs,
      chunks_by_shard: chunksByShard,
      total_jumbo: chunksByShard.reduce((s, r) => s + (r.jumbo || 0), 0)
    };
  } catch (e) {
    result.sharding = { present: true, error: e.message };
  }
}

print(JSON.stringify(result, null, 2));
