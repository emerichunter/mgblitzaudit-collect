# =============================================================================
#  mgblitzaudit — mg_collect.ps1
#  Collecteur MongoDB v1.0  (PowerShell 5.1+)
#  Zero-Knowledge snapshot bundle — replica set + standalone + shardé
#
#  ENCODAGE : UTF-8 avec BOM + CRLF (obligatoire PowerShell 5.1)
#  Alias $HostName pour éviter la collision avec $Host (variable PS intégrée)
#
# =============================================================================
#  PRÉREQUIS
# =============================================================================
#
#  Requis :
#    * MongoDB 6.0+ (standalone, replica set, cluster shardé)
#    * mongosh.exe dans le PATH (variable $env:PATH de la session)
#    * Droits MongoDB : clusterMonitor + readAnyDatabase (sur admin)
#
# =============================================================================
#  Usage:
#    .\mg_collect.ps1 [options]
#
#  Options:
#    -HostName     Hôte MongoDB (défaut: localhost)       # alias, pas $Host
#    -Port         Port MongoDB (défaut: 27017)
#    -User         Utilisateur MongoDB
#    -Password     Mot de passe
#    -AuthDb       Base d'authentification (défaut: admin)
#    -OutputDir    Répertoire de sortie
#
#  Exemple:
#    .\mg_collect.ps1 -HostName monserveur -Port 27017 -User auditeur -Password secret
# =============================================================================
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$HostName  = "localhost",   # ALIAS — évite la collision avec $Host (PS built-in)
    [int]   $Port      = 27017,
    [string]$User      = "",
    [string]$Password  = $env:MG_PASSWORD,
    [string]$AuthDb    = "admin",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"
$KitVersion = "1.0"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Step  { param($msg) Write-Host "  ==> $msg" -ForegroundColor Cyan }
function Ok    { param($msg) Write-Host "  OK   $msg" -ForegroundColor Green }
function Warn  { param($msg) Write-Host "  WARN $msg" -ForegroundColor Yellow }
function Err   { param($msg) Write-Host "  ERR  $msg" -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------------------
# Vérification mongosh
# ---------------------------------------------------------------------------
Step "Vérification des prérequis"
$mongoshCmd = Get-Command mongosh -ErrorAction SilentlyContinue
if (-not $mongoshCmd) {
    Err "mongosh introuvable dans le PATH — installez MongoDB Shell (https://www.mongodb.com/try/download/shell)"
}
Ok "mongosh disponible : $(& mongosh --version 2>&1 | Select-Object -First 1)"

# ---------------------------------------------------------------------------
# Répertoire de sortie
# ---------------------------------------------------------------------------
if ([string]::IsNullOrEmpty($OutputDir)) {
    $Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $OutputDir = "mg_audit_MG_$Stamp"
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path
Ok "Dossier de sortie: $OutputDir"

# ---------------------------------------------------------------------------
# Construction de l'URI de connexion
# ---------------------------------------------------------------------------
function Build-ConnUri {
    param([string]$h, [int]$p, [string]$u, [string]$pw, [string]$authDb, [bool]$direct = $false)
    $directStr = if ($direct) { "&directConnection=true" } else { "" }
    if (-not [string]::IsNullOrEmpty($u)) {
        return "mongodb://${u}:${pw}@${h}:${p}/admin?authSource=${authDb}${directStr}"
    } else {
        return "mongodb://${h}:${p}/admin${directStr}"
    }
}

function Run-Mongosh {
    param([string]$jsContent, [string]$Uri)
    $tmp = [System.IO.Path]::GetTempFileName() + ".js"
    [System.IO.File]::WriteAllText($tmp, $jsContent, [System.Text.Encoding]::UTF8)
    try {
        $out = & mongosh --quiet --norc $Uri < $tmp 2>&1
        return $out -join "`n"
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

$MainUri = Build-ConnUri -h $HostName -p $Port -u $User -pw $Password -authDb $AuthDb

# ---------------------------------------------------------------------------
# Phase 1 — Topologie
# ---------------------------------------------------------------------------
Step "Phase 1 — Détection de la topologie"

$topoJs = @'
const h = db.hello();
print(JSON.stringify({
  isWritablePrimary: h.isWritablePrimary || h.ismaster || false,
  setName: h.setName || null,
  msg: h.msg || null,
  hosts: h.hosts || [],
  primary: h.primary || null,
  me: h.me || null
}));
'@

$topoRaw = Run-Mongosh -jsContent $topoJs -Uri $MainUri
if ([string]::IsNullOrEmpty($topoRaw)) {
    Err "Impossible de joindre MongoDB à ${HostName}:${Port}"
}

$topoObj = $topoRaw | ConvertFrom-Json -ErrorAction SilentlyContinue
$Topology = "standalone"
$SetName  = ""
$TopoHosts = @()
if ($topoObj) {
    if ($topoObj.msg -eq "isdbgrid") {
        $Topology = "sharded"
    } elseif (-not [string]::IsNullOrEmpty($topoObj.setName)) {
        $Topology = "replica_set"
        $SetName  = $topoObj.setName
        $TopoHosts = $topoObj.hosts
    }
}
Ok "Topologie: $Topology$(if ($SetName) { " '$SetName'" })"

# ---------------------------------------------------------------------------
# Phase 2 — Version
# ---------------------------------------------------------------------------
Step "Phase 2 — Version MongoDB"

$verJs = @'
const bi = db.adminCommand({buildInfo: 1});
print(JSON.stringify({ version: bi.version, modules: bi.modules || [] }));
'@

$verRaw = Run-Mongosh -jsContent $verJs -Uri $MainUri
$verObj  = $verRaw | ConvertFrom-Json -ErrorAction SilentlyContinue
$MgVersion = if ($verObj) { $verObj.version } else { "unknown" }
$MgMajor   = ($MgVersion -split "\.")[0]
$MgMinor   = ($MgVersion -split "\.")[1]
$IsPercona = ($verRaw -imatch "percona").ToString().ToLower()

# Renommer le dossier avec la version
$NewDir = $OutputDir -replace "MG_(\d{8}_\d{6})", "MG${MgMajor}${MgMinor}_`$1"
if ($NewDir -ne $OutputDir) {
    Rename-Item -Path $OutputDir -NewName (Split-Path $NewDir -Leaf) -ErrorAction SilentlyContinue
    $OutputDir = $NewDir
    if (-not (Test-Path $OutputDir)) { $OutputDir = (Get-Item $OutputDir).FullName }
}
Ok "MongoDB $MgVersion (majeur: $MgMajor)"

# ---------------------------------------------------------------------------
# Phase 3 — Scripts JS principaux (cluster, security)
# ---------------------------------------------------------------------------
$ScriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent

Step "Phase 3 — Cluster snapshot"
$clusterOut = & mongosh --quiet --norc $MainUri --file "$ScriptDir\mg_cluster.js" 2>&1
[System.IO.File]::WriteAllText("$OutputDir\cluster_snapshot.json", ($clusterOut -join "`n"), [System.Text.Encoding]::UTF8)
Ok "cluster_snapshot.json"

Step "Phase 4 — Snapshot sécurité"
$secOut = & mongosh --quiet --norc $MainUri --file "$ScriptDir\mg_security.js" 2>&1
[System.IO.File]::WriteAllText("$OutputDir\security_snapshot.json", ($secOut -join "`n"), [System.Text.Encoding]::UTF8)
# Vérification zero-knowledge
if (($secOut -join "") -match '"storedKey"|"serverKey"|"salt"\s*:|"iterationCount"') {
    Warn "ALERTE zero-knowledge: bloc credentials détecté dans security_snapshot.json"
} else {
    Ok "security_snapshot.json — zero-knowledge OK"
}

# ---------------------------------------------------------------------------
# Phase 5 — Par nœud : serverStatus
# ---------------------------------------------------------------------------
Step "Phase 5 — Métriques par nœud"
$NodesExpected  = [System.Collections.Generic.List[string]]::new()
$NodesCollected = [System.Collections.Generic.List[string]]::new()
$NodesMissed    = [System.Collections.Generic.List[string]]::new()

$NodesExpected.Add("${HostName}:${Port}")
# Nœuds secondaires (replica set)
if ($Topology -eq "replica_set" -and $TopoHosts.Count -gt 0) {
    foreach ($m in $TopoHosts) {
        if ($m -ne "${HostName}:${Port}") { $NodesExpected.Add($m) }
    }
}

foreach ($nodeAddr in $NodesExpected) {
    $nh = $nodeAddr -replace ":.*$", ""
    $np = [int]($nodeAddr -replace "^.*:", "")
    $nodeUri = Build-ConnUri -h $nh -p $np -u $User -pw $Password -authDb $AuthDb -direct $true
    $nodeJs = @'
const ss = db.adminCommand({serverStatus: 1});
const hi = db.adminCommand({hostInfo: 1});
print(JSON.stringify({
  _family: "node_snapshot",
  _collected_at: new Date().toISOString(),
  host: ss.host, version: ss.version, uptime: ss.uptime,
  connections: ss.connections,
  queues: ss.queues || null,
  globalLock: ss.globalLock,
  wiredTiger: ss.wiredTiger ? { cache: ss.wiredTiger.cache, concurrentTransactions: ss.wiredTiger.concurrentTransactions || null } : null,
  storageEngine: ss.storageEngine,
  mem: ss.mem,
  opcounters: ss.opcounters,
  hostInfo: { system: hi.system, os: hi.os }
}));
'@
    try {
        $nodeOut = Run-Mongosh -jsContent $nodeJs -Uri $nodeUri
        $outFile = "$OutputDir\node_$($nh)_$($np).json"
        [System.IO.File]::WriteAllText($outFile, $nodeOut, [System.Text.Encoding]::UTF8)
        $NodesCollected.Add($nodeAddr)
        Ok "node_${nh}_${np}.json"
    } catch {
        $nodeStub = "{`"_family`":`"node_snapshot`",`"_present`":false,`"_reason`":`"connexion impossible`",`"host`":`"$nh`",`"port`":$np}"
        [System.IO.File]::WriteAllText("$OutputDir\node_${nh}_${np}.json", $nodeStub, [System.Text.Encoding]::UTF8)
        $NodesMissed.Add($nodeAddr)
        Warn "NOEUD NON JOINT: $nodeAddr"
    }
}

# ---------------------------------------------------------------------------
# Phase 6 — Par base
# ---------------------------------------------------------------------------
Step "Phase 6 — Catalog et statistiques par base"

$dbsJs = @'
const dbs = db.adminCommand({listDatabases: 1, nameOnly: true});
const names = dbs.databases.map(d=>d.name).filter(n=>!["local","config"].includes(n));
print(JSON.stringify(names));
'@
$dbsRaw = Run-Mongosh -jsContent $dbsJs -Uri $MainUri
$Databases = try { $dbsRaw | ConvertFrom-Json } catch { @("admin") }
if (-not $Databases) { $Databases = @("admin") }

foreach ($dbname in $Databases) {
    # Catalog
    $catContent = Get-Content "$ScriptDir\mg_catalog.js" -Raw -Encoding UTF8
    $catContent = $catContent -replace "__DBNAME__", $dbname
    $catOut = Run-Mongosh -jsContent $catContent -Uri $MainUri
    [System.IO.File]::WriteAllText("$OutputDir\catalog_db_$dbname.json", $catOut, [System.Text.Encoding]::UTF8)
    Ok "catalog_db_${dbname}.json"

    # Stat
    $statContent = Get-Content "$ScriptDir\mg_stat.js" -Raw -Encoding UTF8
    $statContent = $statContent -replace "__DBNAME__", $dbname
    $statOut = Run-Mongosh -jsContent $statContent -Uri $MainUri
    [System.IO.File]::WriteAllText("$OutputDir\stat_db_$dbname.json", $statOut, [System.Text.Encoding]::UTF8)
    Ok "stat_db_${dbname}.json"
}

# ---------------------------------------------------------------------------
# Phase 7 — SHA256SUMS
# ---------------------------------------------------------------------------
Step "Phase 7 — Empreintes SHA-256"
$sha = [System.Security.Cryptography.SHA256]::Create()
$lines = [System.Collections.Generic.List[string]]::new()
Get-ChildItem -Path $OutputDir -Filter "*.json" | Sort-Object Name | ForEach-Object {
    $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
    $hash  = ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join ""
    $lines.Add("$hash  ./$($_.Name)")
}
[System.IO.File]::WriteAllLines("$OutputDir\SHA256SUMS", $lines, [System.Text.Encoding]::UTF8)
Ok "SHA256SUMS ($($lines.Count) fichiers)"

# ---------------------------------------------------------------------------
# Phase 8 — manifest.json (EN DERNIER)
# ---------------------------------------------------------------------------
Step "Phase 8 — manifest.json (écriture finale)"

$GeneratedAt = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
$nodesExpJson  = $NodesExpected  | ConvertTo-Json -Compress
$nodesCollJson = $NodesCollected | ConvertTo-Json -Compress
$dbsJson       = $Databases      | ConvertTo-Json -Compress

# Inventaire des fichiers
$filesArr = [System.Collections.Generic.List[object]]::new()
Get-ChildItem -Path $OutputDir -Filter "*.json" | Where-Object { $_.Name -ne "manifest.json" } | Sort-Object Name | ForEach-Object {
    $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
    $h = ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join ""
    $filesArr.Add([pscustomobject]@{
        name       = $_.Name
        size_bytes = $_.Length
        modified   = $_.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
        sha256     = $h
    })
}
$filesJson = $filesArr | ConvertTo-Json -Compress

$manifest = @"
{
  "mgblitz_version": "$KitVersion",
  "generated_at": "$GeneratedAt",
  "mongodb_version": "$MgVersion",
  "major_version": $MgMajor,
  "minor_version": $MgMinor,
  "is_percona": $IsPercona,
  "topology": "$Topology",
  "set_name": "$SetName",
  "nodes_expected": $nodesExpJson,
  "nodes_collected": $nodesCollJson,
  "shards": [],
  "databases": $dbsJson,
  "files": $filesJson
}
"@

[System.IO.File]::WriteAllText("$OutputDir\manifest.json", $manifest, [System.Text.Encoding]::UTF8)
Ok "manifest.json écrit en dernier ✓"

# ---------------------------------------------------------------------------
# Résumé et gates
# ---------------------------------------------------------------------------
Write-Host ""
Step "Résumé de la collecte"
Write-Host "  Topologie       : $Topology"       -ForegroundColor DarkGray
Write-Host "  Version         : $MgVersion"      -ForegroundColor DarkGray
Write-Host "  Nœuds attendus  : $($NodesExpected.Count)"  -ForegroundColor DarkGray
Write-Host "  Nœuds collectés : $($NodesCollected.Count)" -ForegroundColor DarkGray
Write-Host "  Bases           : $($Databases.Count)"       -ForegroundColor DarkGray
Write-Host "  Bundle          : $OutputDir"       -ForegroundColor DarkGray

if ($NodesMissed.Count -gt 0) {
    foreach ($m in $NodesMissed) { Warn "NŒUD ATTENDU NON JOINT: $m" }
    Write-Host ""
    Warn "Collecte partielle — $($NodesMissed.Count) nœud(s) manqué(s)"
    exit 0
}

Write-Host ""
Ok "Collecte terminée — exit 0, 0 WARN"
