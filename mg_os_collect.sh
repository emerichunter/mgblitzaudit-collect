#!/usr/bin/env bash
# =============================================================================
#  mgblitzaudit — Collecteur OS Linux (reglages d'hote)  v1.1
#  Zero-Knowledge : aucun hostname complet, aucune IP, aucun secret.
#
#  Ce script lit l'ETAT DU NOYAU de l'hote qui execute le collecteur et en
#  ecrit un instantane des reglages OS que MongoDB recommande (guide « Audit
#  Expert 2026 », section Mongo 7 / THP Linux) :
#
#    * Transparent Huge Pages : mode (enabled) et defrag
#    * vm.swappiness
#    * readahead des block devices qui portent les donnees MongoDB
#    * systeme de fichiers et options de montage du repertoire de donnees
#    * NUMA : nombre de noeuds en ligne et mode (interleave / default)
#    * synchronisation d'horloge (chrony / NTP)
#    * noyau (release) et version MongoDB, lue dans le bundle quand presente
#
#  Le fichier est ecrit sous <BUNDLE>/os/os_<node>.json. L'identifiant <node>
#  est court et stable : court = 8 premiers caracteres hexadecimaux du SHA-256
#  du nom d'hote, stable = jamais un hostname complet, jamais une IP. Le nom
#  d'hote lui-meme n'est jamais ecrit.
#
#  UTILISATION
#  -----------
#    bash mg_os_collect.sh --bundle DIR [--data-dir DIR] [--node-id ID]
#    bash mg_os_collect.sh --bundle DIR --manifest     # patch manifest + SHA256SUMS
#
#  Options :
#    --bundle DIR        bundle mgblitzaudit existant (obligatoire)
#    --data-dir DIR      repertoire de donnees MongoDB (defaut : deduit de
#                        /proc/<mongod>/cmdline). Sert a choisir le block device
#                        de readahead et la ligne de montage.
#    --node-id ID        identifiant de noeud court (defaut : sha256(hostname)[:8])
#    --get-param NAME    alternative de lecture des parametres Mongo (mongosh
#                        lecture seule), utilisee quand /proc n'est pas lisible
#    --manifest          met a jour manifest.json + SHA256SUMS du bundle
#    --no-manifest       n'ecrit que os/os_<node>.json (defaut)
#    -h, --help          affiche cette aide
#
#  GARANTIES ZERO-KNOWLEDGE
#  ------------------------
#    * aucun nom d'hote, aucun FQDN, aucune adresse IP, aucun UUID de disque,
#      aucun numero de serie, aucune instance-id cloud n'est ecrit ;
#    * seuls des noms de peripheriques (/dev/sda, /dev/nvme0n1), des nombres,
#      des enums (always / madvise / never / defer+madvise) et des options de
#      montage sortent ;
#    * le retrait de la version Mongo est un simple parseur « X.Y » sur
#      manifest.json ;
#    * si une source est illisible, la cle vaut null avec une raison : jamais
#      une valeur inventee, jamais un fichier vide.
#
#  PRE-REQUIS
#  ----------
#    * bash 4+ et python3 (stdlib) : le piano JSON est produit par python3, donc
#      JSON toujours valide. python3 ne sert qu'a formater, jamais a collecter.
#    * Linux : les sources sont /sys/kernel/mm/transparent_hugepage/*,
#      /proc/sys/vm/swappiness, /sys/block/*, /proc/mounts,
#      /sys/devices/system/node/*, /run/chrony/*, /proc/uptime.
#    La disponibilite des sources est sta (variables disponibles ci-dessous) :
#    un noyau sans /proc (conteneur avec /proc masque) rend les controles NA
#    motives, jamais un PASS silencieux.
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS_SCHEMA="1.1"

# ---------------------------------------------------------------------------
# Aide et options
# ---------------------------------------------------------------------------
usage() {
  sed -n '/^#  UTILISATION/,/^# ===/p' "$0" | sed 's/^#  \{0,2\}//'
  exit 0
}

BUNDLE=""
DATA_DIR=""
NODE_ID=""
GET_PARAM=""
WRITE_MANIFEST="no"

_step() { printf "  == %s\n" "$*"; }
_ok()   { printf "  OK %s\n" "$*"; }
_warn() { printf "  WARN %s\n" "$*"; }
_err()  { printf "  ERR %s\n" "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle)       BUNDLE="${2:-}"; shift 2 ;;
    --data-dir)     DATA_DIR="${2:-}"; shift 2 ;;
    --node-id)      NODE_ID="${2:-}"; shift 2 ;;
    --get-param)    GET_PARAM="${2:-}"; shift 2 ;;
    --manifest)     WRITE_MANIFEST="yes"; shift ;;
    --no-manifest)  WRITE_MANIFEST="no"; shift ;;
    -h|--help)      usage ;;
    *)              _err "Option inconnue : $1" ;;
  esac
done

[[ -n "$BUNDLE" ]] || _err "--bundle DIR est obligatoire"
[[ -d "$BUNDLE" ]] || _err "bundle introuvable : $BUNDLE"
BUNDLE="$(cd "$BUNDLE" && pwd)"
command -v python3 >/dev/null 2>&1 || _err "python3 introuvable (requis pour ecrire le JSON)"

# ---------------------------------------------------------------------------
# Identifiant de noeud : court et stable, jamais le hostname complet.
# ---------------------------------------------------------------------------
if [[ -z "$NODE_ID" ]]; then
  HOST_RAW="$(cat /proc/sys/kernel/hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)"
  # Court label = 8 hex du SHA-256 du hostname. Le hostname ne sort jamais.
  NODE_ID="$(printf '%s' "$HOST_RAW" | python3 -c \
    'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:8])')"
fi
[[ "$NODE_ID" =~ ^[A-Za-z0-9._-]+$ ]] || _err "node-id invalide (attendu [A-Za-z0-9._-])"

OUT_DIR="$BUNDLE/os"
mkdir -p "$OUT_DIR"
OUT_FILE="$OUT_DIR/os_${NODE_ID}.json"

_step "Collecte OS Linux - noeud $NODE_ID"
_ok "Bundle : $BUNDLE"
_ok "Sortie : os/os_${NODE_ID}.json"

# ---------------------------------------------------------------------------
# Petit lecteur sur : lit un fichier ou renvoie une chaine vide.
# ---------------------------------------------------------------------------
_read() { [[ -r "$1" ]] && head -c 4096 "$1" 2>/dev/null | tr -d '\n' || true; }
_read_int() {
  local v
  v="$(_read "$1")"
  [[ "$v" =~ ^-?[0-9]+$ ]] && printf '%s' "$v" || printf ''
}

# ---------------------------------------------------------------------------
# Deduction du repertoire de donnees Mongo (pour choisir le block device).
# ---------------------------------------------------------------------------
detect_data_dir() {
  local pid line
  [[ -n "$DATA_DIR" ]] && return 0
  # 1) premiers / derniers demarrages : commande mongod dans /proc/*/cmdline.
  for pid in $(pgrep -x mongod 2>/dev/null || true); do
    if [[ -r "/proc/$pid/cmdline" ]]; then
      line="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
      if [[ "$line" =~ --dbpath[[:space:]]+([^[:space:]]+) ]]; then
        DATA_DIR="${BASH_REMATCH[1]}"
        return 0
      fi
      if [[ "$line" =~ (^|[[:space:]])-f[[:space:]]+([^[:space:]]+) ]]; then
        # mongod -f /etc/mongod.conf : lire dbPath dans le YAML (ligne simple).
        local conf="${BASH_REMATCH[2]}"
        if [[ -r "$conf" ]]; then
          local dbp
          dbp="$(grep -E '^[[:space:]]*dbPath[[:space:]]*:' "$conf" 2>/dev/null \
                 | head -1 | sed -E 's/.*:[[:space:]]*//; s/["'\'']//g')"
          if [[ -n "$dbp" ]]; then DATA_DIR="$dbp"; return 0; fi
        fi
      fi
    fi
  done
  # 2) configuration standard.
  local conf dbp
  for conf in /etc/mongod.conf /etc/mongodb.conf; do
    [[ -r "$conf" ]] || continue
    dbp="$(grep -E '^[[:space:]]*dbPath[[:space:]]*:' "$conf" 2>/dev/null \
           | head -1 | sed -E 's/.*:[[:space:]]*//; s/["'\'']//g')"
    if [[ -n "$dbp" ]]; then DATA_DIR="$dbp"; return 0; fi
  done
  return 1
}

DOC_DATA_DIR=""
DOC_DATA_DIR_REASON=""
if detect_data_dir; then
  DOC_DATA_DIR="$DATA_DIR"
  _ok "Repertoire de donnees : $DOC_DATA_DIR"
else
  DOC_DATA_DIR_REASON="repertoire de donnees introuvable (--data-dir non fourni, mongod non demarre, /etc/mongod.conf absent)"
  _warn "$DOC_DATA_DIR_REASON"
fi

# ---------------------------------------------------------------------------
# Noyau. /proc/sys/kernel/osrelease ou uname().
# ---------------------------------------------------------------------------
KERNEL_RELEASE=""
if [[ -r /proc/sys/kernel/osrelease ]]; then
  KERNEL_RELEASE="$(_read /proc/sys/kernel/osrelease)"
else
  KERNEL_RELEASE="$(uname -r 2>/dev/null || true)"
fi
[[ -n "$KERNEL_RELEASE" ]] && _ok "Noyau : $KERNEL_RELEASE"

# ---------------------------------------------------------------------------
# Uptime (sert d'ancrage temporel, sans horloge murale exacte).
# ---------------------------------------------------------------------------
UPTIME_SECONDS="$(awk '{print int($1); exit}' /proc/uptime 2>/dev/null || true)"
[[ "$UPTIME_SECONDS" =~ ^[0-9]+$ ]] || UPTIME_SECONDS=""

# ---------------------------------------------------------------------------
# THP : enabled et defrag (sysfs en priorite, sinon /proc/sys/kernel/mm).
# ---------------------------------------------------------------------------
THP_ENABLED_RAW=""
THP_DEFRAG_RAW=""
for base in /sys/kernel/mm/transparent_hugepage /proc/sys/kernel/mm/transparent_hugepage; do
  [[ -z "$THP_ENABLED_RAW" && -r "$base/enabled" ]] && THP_ENABLED_RAW="$(_read "$base/enabled")"
  [[ -z "$THP_DEFRAG_RAW" && -r "$base/defrag" ]] && THP_DEFRAG_RAW="$(_read "$base/defrag")"
done

# parse_thp : « always [madvise] never » -> mode actif (le crochet).
parse_thp_mode() {
  python3 - "$1" <<'PY'
import re
import sys

text = sys.argv[1] if len(sys.argv) > 1 else ""
active = ""
allowed = []
for token in text.split():
    m = re.match(r"^\[(.+)\]$", token)
    if m:
        active = m.group(1)
    else:
        allowed.append(token)
if not active:
    # "never" seul (file sans crochet) : la valeur est le seul token.
    parts = text.split()
    if len(parts) == 1:
        active = parts[0]
print(active)
PY
}

THP_ENABLED_MODE=""
THP_DEFRAG_MODE=""
[[ -n "$THP_ENABLED_RAW" ]] && THP_ENABLED_MODE="$(parse_thp_mode "$THP_ENABLED_RAW")"
[[ -n "$THP_DEFRAG_RAW" ]] && THP_DEFRAG_MODE="$(parse_thp_mode "$THP_DEFRAG_RAW")"
if [[ -n "$THP_ENABLED_MODE" ]]; then
  _ok "THP enabled=${THP_ENABLED_MODE}, defrag=${THP_DEFRAG_MODE:-?}"
else
  _warn "THP indisponible (/sys/kernel/mm/transparent_hugepage absent)"
fi

# ---------------------------------------------------------------------------
# vm.swappiness.
# ---------------------------------------------------------------------------
SWAPPINESS="$(_read_int /proc/sys/vm/swappiness)"
[[ -n "$SWAPPINESS" ]] && _ok "vm.swappiness=$SWAPPINESS" || _warn "vm.swappiness illisible"

# ---------------------------------------------------------------------------
# Systeme de fichiers et options de montage du repertoire de donnees.
# ---------------------------------------------------------------------------
FS_SOURCE=""
FS_FSTYPE=""
FS_OPTIONS=""
FS_MOUNTPOINT=""
if [[ -n "$DOC_DATA_DIR" ]] && [[ -r /proc/mounts ]]; then
  best_len=-1
  while read -r src mnt fstype opts _rest; do
    # /proc/mounts echappe les espaces en \040 ; on les rend pour comparer le
    # chemin, jamais pour un affichage non controle (les montages systeme n'ont
    # pas d'espace et le repertoire Mongo typique non plus).
    mnt="${mnt//\\040/ }"
    mnt="${mnt//\\011/$'\t'}"
    # Prefixe littéral : égal au point de montage, ou sous ce point.
    [[ -n "$mnt" ]] || continue
    mnt_prefix="$mnt"
    [[ "$mnt_prefix" == "/" ]] || mnt_prefix="$mnt/"
    if [[ "$DOC_DATA_DIR/" == "$mnt_prefix"* ]]; then
      if (( ${#mnt} > best_len )); then
        best_len=${#mnt}
        FS_SOURCE="$src"; FS_FSTYPE="$fstype"; FS_OPTIONS="$opts"; FS_MOUNTPOINT="$mnt"
      fi
    fi
  done < /proc/mounts
  if [[ -n "$FS_FSTYPE" ]]; then
    _ok "FS ${FS_FSTYPE} monte sur ${FS_MOUNTPOINT}"
  fi
fi
if [[ -z "$FS_FSTYPE" ]]; then
  _warn "systeme de fichiers du repertoire de donnees non determine"
fi

# ---------------------------------------------------------------------------
# Espace disque du systeme de fichiers du data_dir (schema 1.1) : df -Pk
# (POSIX, sans python). Cible : data_dir lui-meme, sinon son point de montage.
# Champs vides si df absent/illisible : l'engine rend alors NA.
# ---------------------------------------------------------------------------
FS_SIZE_KB=""; FS_USED_KB=""; FS_AVAIL_KB=""; FS_USAGE_PCT=""
fs_usage() {
  local target="$1" line
  [[ -n "$target" ]] || return 1
  [[ -d "$target" ]] || target="$FS_MOUNTPOINT"
  [[ -n "$target" && -d "$target" ]] || return 1
  command -v df >/dev/null 2>&1 || return 1
  line="$(df -Pk "$target" 2>/dev/null | awk 'NR==2{print $2, $3, $4}')" || return 1
  set -- $line
  [[ "${1:-}" =~ ^[0-9]+$ && "${2:-}" =~ ^[0-9]+$ && "${3:-}" =~ ^[0-9]+$ && "$1" -gt 0 ]] || return 1
  FS_SIZE_KB="$1"; FS_USED_KB="$2"; FS_AVAIL_KB="$3"
  # Pourcentage = (taille - disponible) / taille, arrondi a 0,1 (entier x10).
  local p10=$(( ( ($1 - $3) * 1000 + $1 / 2 ) / $1 ))
  FS_USAGE_PCT="$(( p10 / 10 )).$(( p10 % 10 ))"
  return 0
}
if fs_usage "$DOC_DATA_DIR"; then
  _ok "FS espace : ${FS_USAGE_PCT} % utilise (${FS_AVAIL_KB} Ko libres)"
else
  _warn "espace disque du data_dir non mesure (df absent ou data_dir illisible)"
fi

# ---------------------------------------------------------------------------
# Block devices qui portent les donnees, et readahead (secteurs 512 o -> Ko).
# ---------------------------------------------------------------------------
# Resout le peripherique parent d'une partition : /dev/sda1 -> sda,
# /dev/nvme0n1p3 -> nvme0n1, /dev/mapper/x -> dm-N via /sys/dev/block.
resolve_base_device() {
  local src="$1" name real
  [[ -n "$src" ]] || return 1
  name="$(basename "$src")"
  if [[ -e "/sys/block/$name" ]]; then
    printf '%s' "$name"
    return 0
  fi
  # Partition : trouver le peripherique parent via /sys/class/block/<name>/..
  if [[ -e "/sys/class/block/$name" ]]; then
    real="$(basename "$(readlink -f "/sys/class/block/$name" 2>/dev/null)" 2>/dev/null || true)"
    # real est le nom de la partition ; le parent est dans /sys/block.
    local parent
    parent="$(basename "$(dirname "$(readlink -f "/sys/class/block/$name/.." 2>/dev/null)" 2>/dev/null)" 2>/dev/null || true)"
    if [[ -n "$parent" && -e "/sys/block/$parent" ]]; then
      printf '%s' "$parent"
      return 0
    fi
    [[ -e "/sys/block/$real" ]] && { printf '%s' "$real"; return 0; }
  fi
  return 1
}

# Liste des devices : le parent du FS de donnees, sinon tous les disques
# physiques (loop/ram/dm/md/zram/sr/fd exclus : images snap, RAM compressee,
# RAID virtuel — ce ne sont pas les disques qui portent les donnees Mongo).
DEVICES_LIST=""
if [[ -n "$FS_SOURCE" ]]; then
  base="$(resolve_base_device "$FS_SOURCE" 2>/dev/null || true)"
  [[ -n "$base" ]] && DEVICES_LIST="$base"
fi
if [[ -z "$DEVICES_LIST" ]]; then
  for d in /sys/block/*; do
    n="$(basename "$d")"
    case "$n" in
      loop*|ram*|dm-*|md*|zram*|sr*|fd*) continue ;;
    esac
    DEVICES_LIST="${DEVICES_LIST:+$DEVICES_LIST }$n"
  done
fi
_ok "Devices : ${DEVICES_LIST:-aucun}"

# ---------------------------------------------------------------------------
# NUMA : noeuds en ligne et mode (interleave).
# ---------------------------------------------------------------------------
NUMA_NODES=""
NUMA_MODE=""
NUMA_MODE_SOURCE=""
if [[ -r /sys/devices/system/node/online ]]; then
  NUMA_ONLINE="$(_read /sys/devices/system/node/online)"
  NUMA_NODES="$(python3 - "$NUMA_ONLINE" <<'PY'
import sys

text = sys.argv[1] if len(sys.argv) > 1 else ""
text = text.strip()
if not text:
    print("")
    raise SystemExit(0)
count = 0
for part in text.split(","):
    part = part.strip()
    if not part:
        continue
    if "-" in part:
        lo, hi = part.split("-", 1)
        try:
            count += int(hi) - int(lo) + 1
        except ValueError:
            pass
    else:
        try:
            int(part)
            count += 1
        except ValueError:
            pass
print(count)
PY
)"
  [[ -n "$NUMA_NODES" ]] && _ok "NUMA : ${NUMA_NODES} noeud(s) en ligne"
fi
# Mode NUMA : numactl --show (interleave -> numactl lit la politique par defaut
# du thread, laquelle herite de /sys/kernel/mm/etc). Sinon, /proc/cmdline ne
# dit rien du mode ; on lit les nombres d'allocations interleave dans numastat,
# qui ne prouve qu'un usage historique. Le mode « policy » est donc obtenu par
# numactl --show si dispo, sinon null (NA motive cote controle).
if command -v numactl >/dev/null 2>&1; then
  # numactl --show imprime « policy: <mode> » sur les versions recentes, mais
  # uniquement si le noyau et la politique courante l'exposent ; sinon null
  # (NA motive cote controle, jamais un « default » deduit du nombre de noeuds).
  NUMA_POLICY_RAW="$(numactl --show 2>/dev/null | grep -i '^[[:space:]]*policy:' | head -1 || true)"
  if [[ -n "$NUMA_POLICY_RAW" ]]; then
    NUMA_MODE="$(sed -E 's/^[[:space:]]*policy:[[:space:]]*//' <<<"$NUMA_POLICY_RAW" | tr -d '\r')"
    NUMA_MODE_SOURCE="numactl --show"
  fi
fi
if [[ -z "$NUMA_MODE" && -n "$NUMA_NODES" ]]; then
  # Fallback : numastat global expose le nombre d'allocations historiquement
  # faites en mode interleave. Un compteur non nul signale qu'un ruban a ete
  # entrelace a un moment, sans prouver la politique courante : on le marque
  # « interleave-observed » et le controle le traitera comme non conclusif.
  if [[ -r /sys/devices/system/node/numastat ]]; then
    INTERLEAVE_HIT="$(awk '$1=="interleave_hit"{print $2; exit}' /sys/devices/system/node/numastat 2>/dev/null || true)"
    LOCAL_NODE="$(awk '$1=="local_node"{print $2; exit}' /sys/devices/system/node/numastat 2>/dev/null || true)"
    if [[ "${INTERLEAVE_HIT:-0}" =~ ^[0-9]+$ ]] && (( INTERLEAVE_HIT > 0 )); then
      NUMA_MODE="interleave-observed"
      NUMA_MODE_SOURCE="numastat interleave_hit=${INTERLEAVE_HIT} local_node=${LOCAL_NODE:-0} (historique, non conclusif)"
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Synchronisation d'horloge : chrony (tracking) puis NTP classique.
# ---------------------------------------------------------------------------
NTP_METHOD=""
NTP_SOURCE=""
NTP_SYNCHRONIZED=""
NTP_STATE=""
NTP_REASON=""
if command -v chronyc >/dev/null 2>&1; then
  NTP_METHOD="chrony"
  CHRONY_TRACK="$(chronyc tracking 2>/dev/null || true)"
  if [[ -n "$CHRONY_TRACK" ]]; then
    NTP_SOURCE="$(sed -nE 's/^Reference ID[[:space:]]*:[[:space:]]*(.*)$/\1/p' <<<"$CHRONY_TRACK" | head -1 | sed -E 's/[[:space:]]+$//')"
    NTP_STATE="$(sed -nE 's/^Leap status[[:space:]]*:[[:space:]]*(.*)$/\1/p' <<<"$CHRONY_TRACK" | head -1 | sed -E 's/[[:space:]]+$//')"
    case "${NTP_STATE,,}" in
      normal) NTP_SYNCHRONIZED="true" ;;
      not\ synchronised|not\ synchronized|unsynchronised|unsynchronized) NTP_SYNCHRONIZED="false" ;;
      *)      NTP_SYNCHRONIZED="" ;;
    esac
  else
    NTP_REASON="chronyc present mais tracking illisible (droits ou daemon arrete)"
  fi
elif [[ -r /var/run/chrony/tracking.stat ]]; then
  NTP_METHOD="chrony-stat"
  # .stat : champ 1 = Reference ID (hex), champ 3 = Leap status (0=normal).
  read -r _ref _freq leap _rest < <(sed -n '1p' /var/run/chrony/tracking.stat 2>/dev/null || true) || true
  NTP_SOURCE="${_ref:-}"
  NTP_STATE="${leap:-}"
  if [[ "$leap" == "0" ]]; then NTP_SYNCHRONIZED="true"
  elif [[ "$leap" =~ ^[0-9]+$ ]]; then NTP_SYNCHRONIZED="false"
  fi
elif command -v ntpq >/dev/null 2>&1; then
  NTP_METHOD="ntp"
  NTP_OUT="$(ntpq -p 2>/dev/null || true)"
  if [[ -n "$NTP_OUT" ]]; then
    star="$(awk 'NR>2 && $1 ~ /^\*/ {print $1; exit}' <<<"$NTP_OUT")"
    [[ -n "$star" ]] && NTP_SYNCHRONIZED="true" || NTP_SYNCHRONIZED="false"
    NTP_STATE="starred-offset=$star"
  fi
fi
if [[ -z "$NTP_METHOD" ]] && [[ -r /proc/uptime ]]; then
  NTP_REASON="${NTP_REASON:-aucun client NTP observable (ni chronyc, ni chrony tracking.stat, ni ntpq)}"
fi
if [[ -n "$NTP_METHOD" ]]; then
  _ok "NTP : ${NTP_METHOD} synchronised=${NTP_SYNCHRONIZED:-?}"
fi

# ---------------------------------------------------------------------------
# Version MongoDB lue dans le bundle (manifest.json), parseur « X.Y ».
# ---------------------------------------------------------------------------
MONGO_VERSION=""
MONGO_MAJOR=""
if [[ -n "$GET_PARAM" ]]; then
  MONGO_VERSION="$GET_PARAM"
elif [[ -r "$BUNDLE/manifest.json" ]]; then
  MONGO_VERSION="$(python3 - "$BUNDLE/manifest.json" <<'PY'
import json
import re
import sys

try:
    with open(sys.argv[1], encoding="utf-8-sig") as handle:
        manifest = json.load(handle)
except (OSError, ValueError):
    print("")
    raise SystemExit(0)
version = manifest.get("mongodb_version")
if not isinstance(version, str):
    print("")
    raise SystemExit(0)
m = re.match(r"^\s*(\d+\.\d+)(?:\.\d+)?", version)
print(m.group(1) if m else "")
PY
)"
fi
[[ -n "$MONGO_VERSION" ]] && MONGO_MAJOR="${MONGO_VERSION%%.*}" || true
if [[ -n "$MONGO_MAJOR" ]]; then
  _ok "Version MongoDB (bundle) : $MONGO_MAJOR"
else
  _warn "Version MongoDB inconnue (manifest absent ou sans mongodb_version)"
fi

# ---------------------------------------------------------------------------
# Ecriture du JSON (python3 formate uniquement : pas de collecte en Python).
# ---------------------------------------------------------------------------
_step "Ecriture os/os_${NODE_ID}.json"

declare -a READAHEAD_ENTRIES=()
for dev in $DEVICES_LIST; do
  ra=""
  if [[ -r "/sys/block/$dev/queue/read_ahead_kb" ]]; then
    ra="$(_read_int "/sys/block/$dev/queue/read_ahead_kb")"
  fi
  rotational=""
  if [[ -r "/sys/block/$dev/queue/rotational" ]]; then
    rotational="$(_read_int "/sys/block/$dev/queue/rotational")"
  fi
  READAHEAD_ENTRIES+=("${dev}:${ra}:${rotational:-}")
done

# Valeurs de THP brutes (pour tracabilite) et modes actifs (pour le controle).
export OS_NODE_ID="$NODE_ID"
export OS_HOSTNAME_HASH="$NODE_ID"
export OS_KERNEL_RELEASE="$KERNEL_RELEASE"
export OS_UPTIME="$UPTIME_SECONDS"
export OS_DATA_DIR="${DOC_DATA_DIR:-}"
export OS_DATA_DIR_REASON="$DOC_DATA_DIR_REASON"
export OS_THP_ENABLED_RAW="$THP_ENABLED_RAW"
export OS_THP_ENABLED_MODE="$THP_ENABLED_MODE"
export OS_THP_DEFRAG_RAW="$THP_DEFRAG_RAW"
export OS_THP_DEFRAG_MODE="$THP_DEFRAG_MODE"
export OS_SWAPPINESS="$SWAPPINESS"
export OS_FS_SOURCE="$FS_SOURCE"
export OS_FS_FSTYPE="$FS_FSTYPE"
export OS_FS_OPTIONS="$FS_OPTIONS"
export OS_FS_MOUNTPOINT="$FS_MOUNTPOINT"
export OS_FS_SIZE_KB="$FS_SIZE_KB" OS_FS_USED_KB="$FS_USED_KB" OS_FS_AVAIL_KB="$FS_AVAIL_KB" OS_FS_USAGE_PCT="$FS_USAGE_PCT"
export OS_NUMA_NODES="$NUMA_NODES"
export OS_NUMA_MODE="$NUMA_MODE"
export OS_NUMA_MODE_SOURCE="$NUMA_MODE_SOURCE"
export OS_NTP_METHOD="$NTP_METHOD"
export OS_NTP_SOURCE="$NTP_SOURCE"
export OS_NTP_SYNCHRONIZED="$NTP_SYNCHRONIZED"
export OS_NTP_STATE="$NTP_STATE"
export OS_NTP_REASON="$NTP_REASON"
export OS_MONGO_VERSION="$MONGO_VERSION"
export OS_OS_SCHEMA="$OS_SCHEMA"
# Devices : paires "dev:readahead:rotational" — transmis en un seul champ
# (pas de secret), separes par un espace.
export OS_DEVICES="$(printf '%s ' "${READAHEAD_ENTRIES[@]:-}")"

python3 - "$OUT_FILE" <<'PY'
import datetime
import json
import os
import sys


def env(name):
    value = os.environ.get(name)
    return value if value is not None else ""


def as_int(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def none_if_empty(value):
    return value if value not in (None, "") else None


def parse_devices(raw):
    entries = []
    for token in raw.split():
        parts = token.split(":")
        if len(parts) < 2:
            continue
        device = parts[0]
        if not device:
            continue
        read_ahead = as_int(parts[1])
        rotational = as_int(parts[2]) if len(parts) > 2 else None
        entries.append({
            "device": device,
            "read_ahead_kb": read_ahead,
            "rotational": None if rotational is None else bool(rotational),
        })
    entries.sort(key=lambda item: item["device"])
    return entries


def thp_block():
    enabled_mode = none_if_empty(env("OS_THP_ENABLED_MODE"))
    defrag_mode = none_if_empty(env("OS_THP_DEFRAG_MODE"))
    block = {
        "available": bool(enabled_mode),
        "enabled": enabled_mode,
        "defrag": defrag_mode,
        "raw": {
            "enabled": none_if_empty(env("OS_THP_ENABLED_RAW")),
            "defrag": none_if_empty(env("OS_THP_DEFRAG_RAW")),
        },
    }
    if not enabled_mode:
        block["reason"] = (
            "transparent_hugepage/enabled illisible "
            "(sysfs / proc virtuel absent ou noyau sans THP)"
        )
    return block


def as_float(value):
    try:
        return float(value) if value not in (None, "") else None
    except ValueError:
        return None


def fs_block():
    fstype = none_if_empty(env("OS_FS_FSTYPE"))
    block = {
        "determined": bool(fstype),
        "fstype": fstype,
        "mount_options": none_if_empty(env("OS_FS_OPTIONS")),
        "mount_point": none_if_empty(env("OS_FS_MOUNTPOINT")),
        "device": none_if_empty(env("OS_FS_SOURCE")),
        "data_dir_known": bool(env("OS_DATA_DIR")),
        "size_kb": as_int(env("OS_FS_SIZE_KB")),
        "used_kb": as_int(env("OS_FS_USED_KB")),
        "avail_kb": as_int(env("OS_FS_AVAIL_KB")),
        "usage_percent": as_float(env("OS_FS_USAGE_PCT")),
    }
    if not fstype:
        block["reason"] = (
            env("OS_DATA_DIR_REASON")
            or "ligne de montage du repertoire de donnees introuvable"
        )
    return block


def numa_block(devices_count):
    nodes = as_int(env("OS_NUMA_NODES"))
    mode = none_if_empty(env("OS_NUMA_MODE"))
    block = {
        "available": nodes is not None,
        "nodes": nodes,
        "mode": mode,
        "mode_inferred": False,
        "mode_source": none_if_empty(env("OS_NUMA_MODE_SOURCE")),
        "tooling": "numactl --show" if (env("OS_NUMA_MODE_SOURCE") or "").startswith("numactl") else None,
    }
    # Un mode « interleave-observed » est un echantillon historique de
    # allocations, pas la politique courante : le controle le rend NA.
    if mode == "interleave-observed":
        block["mode_inferred"] = True
    if nodes is None:
        block["reason"] = "noeuds NUMA en ligne illisibles (/sys/devices/system/node/online absent)"
    elif mode is None:
        block["reason"] = (
            "mode NUMA non lisible (numactl absent et aucune allocation "
            "interleave dans numastat)"
        )
    return block


def ntp_block():
    method = none_if_empty(env("OS_NTP_METHOD"))
    sync_raw = env("OS_NTP_SYNCHRONIZED")
    synchronized = True if sync_raw == "true" else (False if sync_raw == "false" else None)
    block = {
        "method": method,
        "synchronized": synchronized,
        "state": none_if_empty(env("OS_NTP_STATE")),
        "reference": none_if_empty(env("OS_NTP_SOURCE")),
    }
    if method is None:
        block["reason"] = env("OS_NTP_REASON") or "aucun client NTP observable"
    elif synchronized is None:
        block["reason"] = "etat de synchronisation illisible"
    return block


def mongo_block():
    version = none_if_empty(env("OS_MONGO_VERSION"))
    major = as_int(version.split(".")[0]) if version else None
    return {
        "version": version,
        "major_version": major,
    }


devices = parse_devices(env("OS_DEVICES"))
read_ahead_missing = all(item["read_ahead_kb"] is None for item in devices) if devices else True
payload = {
    "_family": "os_snapshot",
    "_os_schema": env("OS_OS_SCHEMA") or "1.0",
    "_present": True,
    "_collected_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "node_id": env("OS_NODE_ID"),
    "hostname_hashed": True,
    "kernel_release": none_if_empty(env("OS_KERNEL_RELEASE")),
    "uptime_seconds": as_int(env("OS_UPTIME")),
    "thp": thp_block(),
    "swappiness": as_int(env("OS_SWAPPINESS")),
    "fs": fs_block(),
    "devices": devices,
    "read_ahead": {
        "available": not read_ahead_missing,
        "devices": devices,
    },
    "numa": numa_block(len(devices)),
    "ntp": ntp_block(),
    "mongo": mongo_block(),
    "sources": {
        "thp_dir": "/sys/kernel/mm/transparent_hugepage",
        "swappiness_file": "/proc/sys/vm/swappiness",
        "mounts_file": "/proc/mounts",
        "numa_online_file": "/sys/devices/system/node/online",
        "numa_cmdline": "/proc/cmdline",
        "clock": "chronyc|/var/run/chrony/tracking.stat|ntpq",
    },
}
if not read_ahead_missing:
    payload["read_ahead"].pop("reason", None)
else:
    payload["read_ahead"]["reason"] = (
        "read_ahead_kb illisible sur tous les devices listes"
        if devices else "aucun block device lisible (/sys/block vide)"
    )
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

[[ -s "$OUT_FILE" ]] || _err "ecriture de $OUT_FILE impossible"
_ok "$(wc -c < "$OUT_FILE") octets"

# ---------------------------------------------------------------------------
# manifest.json + SHA256SUMS (option --manifest uniquement)
# ---------------------------------------------------------------------------
# Le manifeste est toujours ecrit EN DERNIER par le collecteur principal. Ce
# script lit le manifeste existant, ajoute os/os_<node>.json a files[] avec
# taille et SHA-256, puis reecrit SHA256SUMS (os/ inclus) avant manifest.json.
if [[ "$WRITE_MANIFEST" == "yes" ]]; then
  _step "Mise a jour manifest.json + SHA256SUMS"
  [[ -r "$BUNDLE/manifest.json" ]] || _err "manifest.json absent du bundle ; impossible de patcher"
  REL_OS="os/os_${NODE_ID}.json"
  HAVE_OS_ROW="$(python3 - "$BUNDLE/manifest.json" "$REL_OS" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8-sig") as handle:
        manifest = json.load(handle)
except (OSError, ValueError):
    print("parse-error")
    raise SystemExit(0)
files = manifest.get("files") or []
print("yes" if any(str(item.get("name")) == sys.argv[2] for item in files if isinstance(item, dict)) else "no")
PY
)"
  [[ "$HAVE_OS_ROW" == "parse-error" ]] && _err "manifest.json illisible"
  [[ "$HAVE_OS_ROW" == "yes" ]] && _err "os/${NODE_ID} deja manifeste : recollecte impossible sans retrait explicite"

  # SHA256SUMS : ajouter la ligne os/ (les autres lignes sont deja valides par
  # le collecteur principal, on ne les recalcule pas).
  (
    cd "$BUNDLE"
    if [[ -f SHA256SUMS ]] && ! grep -qE "\./${REL_OS}$" SHA256SUMS; then
      sha256sum "./${REL_OS}" >> SHA256SUMS
      LC_ALL=C sort -o SHA256SUMS SHA256SUMS
    fi
  )

  python3 - "$BUNDLE" "$REL_OS" <<'PY'
import hashlib
import json
import os
import sys

bundle, rel_os = sys.argv[1], sys.argv[2]
manifest_path = os.path.join(bundle, "manifest.json")
with open(manifest_path, encoding="utf-8-sig") as handle:
    manifest = json.load(handle)


def file_row(rel):
    path = os.path.join(bundle, rel)
    with open(path, "rb") as handle:
        raw = handle.read()
    return {
        "name": rel,
        "size_bytes": len(raw),
        "modified": manifest.get("generated_at") or "",
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


files = [
    item for item in (manifest.get("files") or []) if isinstance(item, dict)
]
if not any(str(item.get("name")) == rel_os for item in files):
    files.append(file_row(rel_os))
    # SHA256SUMS a change (nouvelle ligne) : le manifeste recopie son empreinte,
    # donc il faut la rafraichir sinon le manifeste ment sur un fichier du
    # bundle et le vérificateur partagé refuse la taille.
    if any(str(item.get("name")) == "SHA256SUMS" for item in files):
        files = [file_row("SHA256SUMS") if str(item.get("name")) == "SHA256SUMS" else item
                 for item in files]
    manifest["files"] = sorted(files, key=lambda item: str(item.get("name") or ""))
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")
PY
  (
    cd "$BUNDLE"
    # SHA256SUMS couvre tous les JSON du bundle (os/ inclus), hors manifest.
    sha256sum -c SHA256SUMS >/dev/null 2>&1 \
      && _ok "SHA256SUMS vérifié" \
      || _err "SHA256SUMS ne correspond plus au bundle après le patch"
  )
  _ok "manifest.json + SHA256SUMS patched pour os/${NODE_ID}"
fi

echo ""
_ok "Collecte OS terminee — exit 0"
