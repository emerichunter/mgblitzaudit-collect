# mgBlitzAudit Collect

`mgBlitzAudit Collect` is a zero-knowledge MongoDB assessment collector: it
captures the metadata and statistics a DBA needs to review performance,
stability and security, without extracting documents.

It runs the same way on a standalone instance, a replica set and a sharded
cluster (through `mongos`).

## What it collects

- **Cluster snapshot**: topology (standalone, replica set or sharded, detected
  from `hello` / `isdbgrid`), server version, connection counts, replication
  info and default read/write concern.
- **Per database**: collections and options, index definitions with
  `$indexStats` access counters, TTL indexes, `$collStats` sizes and collection
  scans.
- **Statistics**: `serverStatus` (WiredTiger cache, queues, tickets), oplog
  window, replication lag.
- **Advanced WiredTiger** (per node): History Store on-disk size
  (`WiredTigerHS.wt` via `wiredTiger.historyStorageStats`), History Store cache
  footprint, dirty ratio, application-thread evictions, operations timed out
  waiting for cache space, open files and dhandles; extended WiredTiger tickets
  with `queueLength` and `totalTimeQueuedMicros`; `flowControl`
  (`isLagged`, `isLaggedCount`); per-member replication lag. The replica set
  configuration carries the arbiter list, `data_bearing_count` and
  `writeConcernMajorityJournalDefault` for PSA topology assessment.
- **Security snapshot**: `authorizationEnabled` read from the server, users
  with their database and role names, TLS settings, `bindIp`, audit log
  configuration, JavaScript execution, localhost auth bypass. Credential blocks
  are never exported: only the mechanism type (`SCRAM-SHA-256`, `X509`, ...).
- **Sharding snapshot** (on a sharded cluster): `config.shards`,
  `config.collections` with shard keys, chunk distribution per shard, jumbo
  chunks, balancer state, cluster version, sharded databases. Advanced blocks
  (L11.6): pending `config.rangeDeletions` (count and pending, never the
  min/max bounds), `autoMergerIntervalSecs` cluster parameter (8.0),
  time series collections sharded on their time field, and `getQuerySettings`
  entries (8.0). Each is read conditionally: a key missing on a version is
  reported `null`, never a crash.
- **Per collection** (L11.6): `freeStorageSize`/`storageSize` fragmentation
  ratio, `numOrphanDocs`, time series bucket counters
  (`numBucketsClosedDueToMemoryThreshold`, `...DueToSize`, `...DueToCount`,
  `...DueToSchemaChange`), the collection validator
  (`_validator_present`, `validationLevel`, `validationAction`), and a
  single-document sample of indexed array fields (field name, type and array
  length only — never a value).
- **TTL monitor**: the server parameter `ttlMonitorEnabled` is collected per
  node (`ttl_monitor_enabled`), so an inoperative retention monitor is visible.
- **Profile digest**: when the server already runs the database profiler, the
  collector exports aggregated counters per query shape (hashed shape, call
  count, `docsExamined`, `keysExamined`, `nreturned`, duration) and, for the
  entries it sees in `system.profile`, a normalized command filter
  (`command_filter_normalized`) in which every literal (string, number, boolean,
  date) is replaced server-side by `?` before it leaves the node; never a
  predicate value and never a document.

- **OS settings** (`mg_os_collect.sh`, L11.7): per-host Linux snapshot written
  as `os/os_<node>.json` — Transparent Huge Pages (`enabled`/`defrag` modes),
  `vm.swappiness`, data-device readahead, filesystem and mount options, NUMA
  (online nodes, mode), clock synchronisation (chrony/ntp) and kernel release.
  The MongoDB version is read from the bundle manifest. The file is hashed in
  `SHA256SUMS` and listed in `manifest.json`. The node id is the first 8 hex
  characters of `sha256(hostname)`: the full hostname, any IP and any secret
  never leave the host. Collection runs automatically when `mg_collect.sh`
  reads the host itself (`/proc` readable) and not through
  `--docker-container`; `--with-os` forces it, `--no-os` disables it.

- **Replication flow control** (L11.8): each `node_*.json` carries
  `serverStatus.flowControl` (`isLagged`, `isLaggedCount`, `isLaggedTimeMicros`,
  `targetRateLimit`); the `STAB-M08` control flags a data-bearing node (primary
  or secondary, never an arbiter) whose flow control fired. Absent on mongos /
  MongoDB < 4.2 → NA famille.

## What does not leave the server

Documents, filter predicates, user passwords and password hashes. Query shapes
are hashed with SHA-256. The connection string is stored redacted
(`mongodb://host:port/?authSource=admin`), and the password is never written to
the bundle, the manifest, `SHA256SUMS` or a file name.

## Requirements

- MongoDB 6.0, 7.0, 8.0 or 9.0.
- `mongosh` on the machine running the collector, or inside the container when
  using the Docker option.
- `bash` 4+ and `python3` for the manifest.

## Quick start

```bash
# no authentication
./mg_collect.sh --host localhost --port 27017

# with authentication (keep the password out of argv)
./mg_collect.sh --host mongo.example.com --port 27017 \
  --user auditeur --password-file /run/secrets/mongo

# inside a container
MG_USER=auditeur MG_PASS=... ./mg_collect.sh --docker-container mg-prod
```

`--auth-db` selects the authentication database (default `admin`),
`--output-dir` chooses the destination. `MG_USER` / `MG_PASSWORD` (or
`MG_PASS`) can replace the flags.

## Recommended privileges

Use a dedicated account with `read` on the databases to audit, plus
`clusterMonitor` for cluster-level statistics. The collector never needs write
access.

## Supported versions

| Version | Replica set | Sharded cluster |
|---|---|---|
| MongoDB 6.0 | Validated live | Commands exist; matrix to replay |
| MongoDB 7.0 | Validated live | Commands exist; matrix to replay |
| MongoDB 8.0 | Validated live | Validated live (8.0.40) |
| MongoDB 9.0 | Validated live (9.0.2) | Validated live (9.0.2) |

Replica set `13 passés / 0 échoué / 2 ignorés`, sharded `13 / 0 / 11`.

Authentication (keyfile-protected replica set) was validated live on 6.0, 7.0,
8.0 and 9.0 (`14 passés / 0 échoué / 4 ignorés` on 9.0.2 : the L11.6 controls
report for real instead of `NA famille` on this build).

The sharded path is validated live on **8.0.40 and 9.0.2**. The administrative
commands it relies on (`config.shards`, `config.collections`,
`config.chunks`, `balancerStatus`, `$collStats`) exist on 6.0 and 7.0, but the
sharded 6.0 / 7.0 matrix has **not** been replayed yet (the version images have
to be re-pulled and disk is tight). Until it is, treat sharded 6.0 / 7.0 as
unverified rather than supported.

Atlas and other managed offerings are not yet covered: they refuse the
administrative commands the collector relies on, and the affected sections are
written as `_present: false` with a reason rather than silently empty.

## Verifying a bundle

```bash
bash tests/battle-test.sh /path/to/bundle
python3 tests/mongo/check_findings.py --bundle /path/to/bundle
python3 tests/mongo/check_findings.py --bundle /path/to/bundle \
  --expected tests/mongo/expected-auth.tsv   # authenticated fixture

# L11.5 : prove each advanced WiredTiger / PSA control flips on a corrupted
# bundle (harness == engine). Needs a healthy seeded bundle.
python3 tests/mongo/proof-l115-corruption.py --bundle /path/to/bundle

# L11.7 : OS collector and OS control flips (harness == engine). The bundle
# must carry an os/ folder (run mg_os_collect.sh --manifest first).
bash mg_os_collect.sh --bundle /path/to/bundle --manifest
python3 tests/mongo/proof-l117-os-corruption.py --bundle /path/to/bundle

# L11.8 : flow control (STAB-M08) flips on a replica-set bundle (harness == engine).
python3 tests/mongo/proof-l118-flowcontrol-corruption.py --bundle /path/to/bundle
```

The `mongo_l117` control family (OS settings: THP per version, swappiness,
readahead, NTP, NUMA) renders a motivated `NA famille` — counted out of the
reference counters, like every bundle without an `os/` folder — and a real
verdict otherwise.

The test fixtures are `tests/mongo/seed-ALL.js` (replica set) and
`tests/mongo/seed-sharded.js` (sharded cluster). The `mongo_l115` control family
(History Store, application cache, tickets, PSA topology) renders a motivated
`NA famille` — counted out of the reference counters — on a bundle predating
L11.5 and a real verdict otherwise.

## License

MIT. See [LICENSE](LICENSE).
