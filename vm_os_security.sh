#!/usr/bin/env bash
# =============================================================================
#  blitzcost-collect / vm_os_security.sh — Linux host security collection for
#  Bundle S (securite DEHORS l'instance : OS + reseau, self-managed EC2/VM/bare).
#
#  Zero-knowledge, idempotent, pas de dependance Python/jq sur la cible.
#  Chaque valeur est une MESURE brute, provenance tracee : le moteur
#  (cost_engine/rule_os_sec.py) derive seul les statuts OK/FAIL/WARN/INFO.
#  Lecture seule : aucune commande de mutation (pas de iptables -I, pas de
#  setenforce 0), aucun secret collecte (pas de contenu de donnees, pas de
#  cles, pas d'env, métadonnées de fichiers uniquement : mode/owner/group).
#
#  Mesures (provenance tracee dans chaque objet)
#    listening  ss -tlnp (fallback netstat -tlnp) : adresse, port, proto,
#               process et pid de chaque service en ecoute
#    firewall   iptables -L -n (compte de regles), ufw status, firewalld
#               --state, nft list ruleset -> "active": true/false/null
#    datadir    mode + owner + group des repertoires de donnees connus
#               (PostgreSQL, MySQL/MariaDB, MongoDB, Redis)
#    socket     mode + owner + group des sockets unix connues
#    processes  user / comm / exe de chaque pid en ecoute (ps + /proc/<pid>/exe)
#    mac        SELinux (getenforce) / AppArmor (aa-status)
#    configs    mode + owner de pg_hba.conf, my.cnf, mongod.conf, .pgpass
#    ssh        ecoute sur le port 22 (adresse brute, process ; le moteur
#               decide si cette exposition merite WARN/INFO)
#
#  Sortie -> os_security.json (famille os_security, volet "self"). Le volet
#  "managed" (flottes RDS/Aurora, produit par cost_collect.sh en mode aws) est
#  declare absent, SAUF si le fichier cible contient deja un volet "managed" :
#  dans ce cas il est preserve tel quel (fusion, jamais d'ecrasement).
#
#  Usage
#    bash vm_os_security.sh --out DIR
#    --out DIR    repertoire du bundle coût dans lequel ecrire (requis)
#    -h|--help    affiche cette aide
#
#  Test hook : BLITZCOST_NOW=<ISO UTC> fige l'horodatage (fixtures deterministes).
#  Aucun fichier supprime (aucun rm) : le travail temporaire vit sous mktemp.
# =============================================================================
set -uo pipefail

KIT_VERSION="1.0"
WARNS=0

info()  { printf 'INFO  %s\n' "$*"; }
warn()  { WARNS=$((WARNS + 1)); printf 'WARN  %s\n' "$*" >&2; }
die()   { printf 'ERROR %s\n' "$*" >&2; exit 1; }
usage_error() { printf 'ERROR %s\n' "$*" >&2; printf 'try: bash %s --help\n' "$0" >&2; exit 2; }

json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\010\013-\037'
}

utc_now() {
  if [[ -n "${BLITZCOST_NOW:-}" ]]; then printf '%s' "$BLITZCOST_NOW"; else date -u +%Y-%m-%dT%H:%M:%SZ; fi
}

num_or_null() {
  [[ -n "$1" && "$1" =~ ^[0-9]+$ ]] && { printf '%s' "$1"; return; }
  printf 'null'
}

emit_obj() {  # "$path" "$mode" "$owner" "$group" "$source"
  printf '{"path":"%s","mode":"%s","owner":"%s","group":"%s","source":"%s"}' \
    "$(json_escape "$1")" "$(json_escape "$2")" "$(json_escape "$3")" "$(json_escape "$4")" "$(json_escape "$5")"
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)     [[ $# -ge 2 ]] || usage_error "option $1 needs a value"; OUT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,44p' "$0"; exit 0 ;;
    *)         usage_error "unknown option: $1" ;;
  esac
done
[[ -n "$OUT" ]] || usage_error "--out is required"
mkdir -p "$OUT" || die "cannot create output directory: $OUT"

NOW="$(utc_now)"
HOST="$(hostname 2>/dev/null || printf 'unknown')"
SEC_FILE="$OUT/os_security.json"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/blitzcost-ossec.XXXXXX")" || die "cannot create a temporary directory"
LST="$WORK/listening.tsv"
PRC="$WORK/processes.tsv"

info "os_security: collecting self-managed host facts (zero-knowledge, read-only)"

# ---------------------------------------------------------------------------
# 1. listening — ss -tlnp, fallback netstat -tlnp
#    TSV: addr|port|proto|process|pid  (source fixed below)
# ---------------------------------------------------------------------------
LISTENING_SRC=""
: > "$LST"
if command -v ss >/dev/null 2>&1; then
  LISTENING_SRC="ss -tlnp"
  ss -tlnp 2>/dev/null | tail -n +2 | while IFS= read -r line; do
    local_addr="$(printf '%s' "$line" | awk '{print $4}')"
    rest="$(printf '%s' "$line" | awk '{for (i=5;i<=NF;i++) printf "%s%s", (i>5?" ":""), $i}')"
    [[ "$local_addr" =~ :[0-9]+$ ]] || continue
    port="${local_addr##*:}"
    addr="${local_addr%:*}"
    addr="${addr#[}"; addr="${addr%]}"
    process=""; pid=""
    if [[ "$rest" == *'users:'* ]]; then
      process="$(printf '%s' "$rest" | sed -n 's/.*users:((\"\([^"]*\)\".*/\1/p')"
      pid="$(printf '%s' "$rest" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')"
    fi
    printf '%s|%s|%s|%s|%s\n' "${addr:-?}" "$port" "tcp" "${process:-}" "${pid:-}" >> "$LST"
  done
elif command -v netstat >/dev/null 2>&1; then
  LISTENING_SRC="netstat -tlnp"
  netstat -tlnp 2>/dev/null | tail -n +3 | while IFS= read -r line; do
    read -r _ _ _ local_addr _ _ prog <<< "$line"
    [[ "$local_addr" =~ :[0-9]+$ ]] || continue
    port="${local_addr##*:}"
    addr="${local_addr%:*}"
    addr="${addr#[}"; addr="${addr%]}"
    process=""; pid=""
    if [[ -n "$prog" ]] && [[ "$prog" != "-" ]]; then
      pid="${prog##*/}"; process="${prog%/*}"
      [[ "$process" == "$pid" ]] && process=""
    fi
    printf '%s|%s|%s|%s|%s\n' "${addr:-?}" "$port" "tcp" "${process:-}" "${pid:-}" >> "$LST"
  done
else
  warn "ss and netstat are both missing: listening ports not measured"
fi

# ---------------------------------------------------------------------------
# 2. firewall — iptables rules count, ufw status, firewalld state, nft rules
#    -> FW_ACTIVE = true | false | null (unmeasured)
# ---------------------------------------------------------------------------
FW_IPTABLES='{"available":false,"reason":"not installed"}'
FW_UFW='{"available":false,"reason":"not installed"}'
FW_FIREWALLD='{"available":false,"reason":"not installed"}'
FW_NFT='{"available":false,"reason":"not installed"}'
IPT_RULES="null"; UFW_ST="null"; FWD_ST="null"; NFT_RULES="null"
FW_ANY_TOOL=false

if command -v iptables >/dev/null 2>&1; then
  FW_ANY_TOOL=true
  n="$(iptables -L -n 2>/dev/null | awk 'BEGIN{n=0} !/^$/ && !/^Chain / && !/^target / {n++} END {print n+0}')"
  rc=$?
  if [[ $rc -ne 0 || -z "$n" ]]; then
    warn "iptables -L -n failed (permissions?) : firewall rules not measured"
    FW_IPTABLES='{"available":true,"rules":null,"reason":"iptables -L -n failed"}'
  else
    IPT_RULES="$n"
    FW_IPTABLES="{\"available\":true,\"rules\":$n,\"source\":\"iptables -L -n\"}"
  fi
fi

if command -v ufw >/dev/null 2>&1; then
  FW_ANY_TOOL=true
  u="$(ufw status 2>/dev/null | sed -n '1s/^Status: //p' | tr -d '\r\n')"
  if [[ -n "$u" ]]; then
    UFW_ST="$u"
    FW_UFW="{\"available\":true,\"status\":\"$(json_escape "$u")\",\"source\":\"ufw status\"}"
  else
    warn "ufw status failed : ufw state not measured"
    FW_UFW='{"available":true,"status":null,"reason":"ufw status failed"}'
  fi
fi

if command -v firewall-cmd >/dev/null 2>&1; then
  FW_ANY_TOOL=true
  f="$(firewall-cmd --state 2>/dev/null | tr -d '\r\n')"
  if [[ -n "$f" ]]; then
    FWD_ST="$f"
    FW_FIREWALLD="{\"available\":true,\"state\":\"$(json_escape "$f")\",\"source\":\"firewall-cmd --state\"}"
  else
    warn "firewall-cmd --state failed : firewalld state not measured"
    FW_FIREWALLD='{"available":true,"state":null,"reason":"firewall-cmd --state failed"}'
  fi
fi

if command -v nft >/dev/null 2>&1; then
  FW_ANY_TOOL=true
  m="$(nft list ruleset 2>/dev/null | wc -l | tr -d ' ')"
  if [[ -n "$m" ]]; then
    NFT_RULES="$m"
    FW_NFT="{\"available\":true,\"rules\":$m,\"source\":\"nft list ruleset\"}"
  else
    warn "nft list ruleset failed : nftables rules not measured"
    FW_NFT='{"available":true,"rules":null,"reason":"nft list ruleset failed"}'
  fi
fi

FW_ACTIVE="null"
if [[ "$FW_ANY_TOOL" == "true" ]]; then
  FW_ACTIVE="false"
  ( [[ "$IPT_RULES" =~ ^[0-9]+$ && "$IPT_RULES" -gt 0 ]] ) && FW_ACTIVE="true"
  [[ "$UFW_ST" == "active" ]] && FW_ACTIVE="true"
  [[ "$FWD_ST" == "running" ]] && FW_ACTIVE="true"
  ( [[ "$NFT_RULES" =~ ^[0-9]+$ && "$NFT_RULES" -gt 0 ]] ) && FW_ACTIVE="true"
fi

# ---------------------------------------------------------------------------
# 3. datadir / socket / configs — stat candlestick paths, existing only
# ---------------------------------------------------------------------------
DATADIRS=(
  /var/lib/postgresql
  /var/lib/pgsql
  /var/lib/pgsql/data
  /var/lib/mysql
  /var/lib/mongodb
  /var/lib/redis
)
SOCKETS=(
  /var/run/postgresql/.s.PGSQL.5432
  /tmp/.s.PGSQL.5432
  /var/run/mysqld/mysqld.sock
  /var/run/mysqld/mysqld.sock.lock
  /var/run/mysql.sock
  /tmp/mongodb-27017.sock
  /var/run/redis/redis-server.sock
  /tmp/redis.sock
)
CONFIG_FILES=(
  /etc/postgresql/*/main/pg_hba.conf
  /etc/postgresql/*/*/pg_hba.conf
  /var/lib/postgresql/*/*/pg_hba.conf
  /etc/mysql/my.cnf
  /etc/mysql/mysql.conf.d/mysqld.cnf
  /etc/my.cnf
  /root/.my.cnf
  /etc/mongod.conf
  /var/lib/postgresql/.pgpass
  /root/.pgpass
)

stat_path() {  # path -> "mode owner group"
  stat -c '%a %U %G' "$1" 2>/dev/null || true
}

push_datadirs=''
first=1
for p in "${DATADIRS[@]}"; do
  [[ -d "$p" ]] || continue
  s="$(stat_path "$p")"
  [[ -n "$s" ]] || continue
  read -r mode owner group <<< "$s"
  (( first )) || push_datadirs+=','
  first=0
  push_datadirs+="$(emit_obj "$p" "$mode" "$owner" "$group" 'stat -c "%a %U %G"')"
done

push_sockets=''
first=1
for p in "${SOCKETS[@]}"; do
  [[ -e "$p" ]] || continue
  s="$(stat_path "$p")"
  [[ -n "$s" ]] || continue
  read -r mode owner group <<< "$s"
  (( first )) || push_sockets+=','
  first=0
  push_sockets+="$(emit_obj "$p" "$mode" "$owner" "$group" 'stat -c "%a %U %G"')"
done

push_configs=''
first=1
for g in "${CONFIG_FILES[@]}"; do
  # glob safety: no match -> literal asterisk path, skipped by the -f test
  for p in $g; do
    [[ -f "$p" ]] || continue
    s="$(stat_path "$p")"
    [[ -n "$s" ]] || continue
    read -r mode owner group <<< "$s"
    (( first )) || push_configs+=','
    first=0
    push_configs+="$(emit_obj "$p" "$mode" "$owner" "$group" 'stat -c "%a %U %G"')"
  done
done

# ---------------------------------------------------------------------------
# 4. processes — user / comm / exe of every listening pid (root detectable)
# ---------------------------------------------------------------------------
: > "$PRC"
seen_pids=""
while IFS='|' read -r _ port _ _ pid; do
  [[ "$pid" =~ ^[0-9]+$ ]] || continue
  [[ " $seen_pids " == *" $pid "* ]] && continue
  seen_pids="$seen_pids $pid"
  user="$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' \t')"
  comm="$(ps -o comm= -p "$pid" 2>/dev/null | tr -d ' \t')"
  exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  printf '%s|%s|%s|%s\n' "$pid" "$user" "$comm" "$exe" >> "$PRC"
done < "$LST"

# ---------------------------------------------------------------------------
# 5. mac — SELinux / AppArmor status (raw)
# ---------------------------------------------------------------------------
SE_PRESENT="false"; SE_MODE=""; AA_PRESENT="false"; AA_STATUS=""
if command -v getenforce >/dev/null 2>&1; then
  SE_PRESENT="true"
  SE_MODE="$(getenforce 2>/dev/null | tr -d '\r\n' | tr -d ' ')"
  if [[ -z "$SE_MODE" ]]; then
    warn "getenforce failed (no SELinux tooling?): SELinux not measured"
    SE_MODE="null"
  else
    SE_MODE="\"$(json_escape "$SE_MODE")\""
  fi
fi
if command -v aa-status >/dev/null 2>&1; then
  AA_PRESENT="true"
  if aa-status >/dev/null 2>&1; then
    if aa-status 2>/dev/null | grep -q 'are in enforce mode'; then
      AA_STATUS="enforce"
    elif aa-status 2>/dev/null | grep -q 'are in complain mode'; then
      AA_STATUS="complain"
    else
      AA_STATUS="unconfined"
    fi
  else
    warn "aa-status failed (AppArmor not loaded?): AppArmor not measured"
  fi
fi

# ---------------------------------------------------------------------------
# 6. ssh — raw listener on port 22 (engine decides WARN/INFO)
# ---------------------------------------------------------------------------
ssh_json="null"
while IFS='|' read -r addr port _ process pid; do
  if [[ "$port" == "22" ]]; then
    ssh_json="{\"address\":\"$(json_escape "$addr")\",\"port\":22,\"process\":\"$(json_escape "$process")\",\"pid\":$(num_or_null "$pid"),\"source\":\"$LISTENING_SRC\"}"
    break
  fi
done < "$LST"

# ---------------------------------------------------------------------------
# 7. preserve an existing "managed" section (cost_collect.sh aws mode)
# ---------------------------------------------------------------------------
managed_json='{"_present":false,"_reason":"managed fleets are measured by cost_collect.sh --provider aws"}'
if [[ -f "$SEC_FILE" ]]; then
  mg="$(awk '
    BEGIN { grab=0; depth=0; in_str=0; out="" }
    {
      for (i = 1; i <= length($0); i++) {
        c = substr($0, i, 1)
        if (!grab && c == "\"") {
          # find "managed" only at top level (depth==0) : look ahead
          if (depth == 0 && substr($0, i, 9) == "\"managed\"") {
            j = i
            while (j <= length($0) && substr($0, j, 1) != "{") j++
            if (j <= length($0)) { grab = 1; depth = 0; out = "{" ; i = j }
          }
        }
        if (grab && i > 0) {
          c = substr($0, i, 1)
          if (c == "\"") in_str = !in_str
          if (!in_str && c == "{") depth++
          if (!in_str && c == "}") depth--
          out = out c
          if (depth == 0) { print out; exit }
        }
      }
    }
  ' "$SEC_FILE")"
  if [[ -n "$mg" ]]; then
    managed_json="$mg"
    info "existing managed section preserved in os_security.json"
  else
    warn "existing os_security.json has no readable managed section: rewriting with managed declared absent"
  fi
else
  info "no existing os_security.json: creating a fresh one"
fi

# ---------------------------------------------------------------------------
# 8. assemble os_security.json
# ---------------------------------------------------------------------------
emit_tsv_array() {  # $1=file  -> JSON array of {"address","port","proto","process","pid"}
  printf '['
  local first=1
  while IFS='|' read -r addr port proto process pid; do
    [[ -n "${addr}${port}" ]] || continue
    (( first )) || printf ','
    first=0
    printf '{"address":"%s","port":%s,"proto":"%s","process":"%s","pid":%s,"source":"%s"}' \
      "$(json_escape "$addr")" "$(num_or_null "$port")" "tcp" \
      "$(json_escape "$process")" "$(num_or_null "$pid")" "$LISTENING_SRC"
  done < "$1"
  printf ']'
}

emit_proc_array() {
  printf '['
  local first=1
  while IFS='|' read -r pid user comm exe; do
    (( first )) || printf ','
    first=0
    printf '{"pid":%s,"user":"%s","comm":"%s","exe":"%s","source":"ps -o user=,comm= -p; /proc/<pid>/exe"}' \
      "$(num_or_null "$pid")" "$(json_escape "$user")" "$(json_escape "$comm")" "$(json_escape "$exe")"
  done < "$1"
  printf ']'
}

{
  printf '{\n'
  printf ' "_meta":{"family":"os_security","kit":"blitzcost-collect","kit_version":"%s","tier":"T4","collected_at":"%s","hostname":"%s","mode":"self"},\n' \
    "$(json_escape "$KIT_VERSION")" "$(json_escape "$NOW")" "$(json_escape "$HOST")"
  printf ' "self":{\n'
  printf '  "_present":true,\n'
  printf '  "listening":'
  emit_tsv_array "$LST"
  printf ',\n'
  printf '  "firewall":{"active":%s,"tools":{"iptables":%s,"ufw":%s,"firewalld":%s,"nft":%s}},\n' \
    "$FW_ACTIVE" "$FW_IPTABLES" "$FW_UFW" "$FW_FIREWALLD" "$FW_NFT"
  printf '  "datadir":[%s],\n' "$push_datadirs"
  printf '  "socket":[%s],\n' "$push_sockets"
  printf '  "processes":'
  emit_proc_array "$PRC"
  printf ',\n'
  printf '  "mac":{"selinux":{"present":%s,"mode":%s,"source":"getenforce"},"apparmor":{"present":%s,"status":%s,"source":"aa-status"}},\n' \
    "$SE_PRESENT" "${SE_MODE:-null}" "$AA_PRESENT" "$([[ -n "$AA_STATUS" ]] && printf '"%s"' "$(json_escape "$AA_STATUS")" || printf 'null')"
  printf '  "configs":[%s],\n' "$push_configs"
  printf '  "ssh":%s\n' "$ssh_json"
  printf ' },\n'
  printf ' "managed":%s\n' "$managed_json"
  printf '}\n'
} > "$SEC_FILE"

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------
if (( WARNS > 0 )); then
  printf 'WARN  %s warning(s) above: this collection is NOT clean\n' "$WARNS" >&2
else
  info "collection clean (0 warnings)"
fi
info "os_security written: $SEC_FILE"
exit 0
