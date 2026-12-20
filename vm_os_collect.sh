#!/usr/bin/env bash
# =============================================================================
#  blitzcost-collect / vm_os_collect.sh — Linux VM/OS stats for Bundle V (tuning).
#
#  Zéro-knowledge, idempotent, pas de dépendance Python/jq sur la cible.
#  Pas de données inventées, jamais d'échec fatal pour un outil absent.
#
#  V1 — Probe des outils disponibles : vmstat, iostat, mpstat, free, numactl,
#       sar (et si la collecte sar est active), /etc/os-release.
#       Sortie → tool_probe.json
#  V2 — Collecte vm_os : RAM, CPU, Disque, OS, paramètres kernel.
#       Sortie → vm_os.json
#
#  Usage
#    bash vm_os_collect.sh --out DIR [--data-dir DIR]
#
#    --out DIR          répertoire de sortie (requis)
#    --data-dir DIR     répertoire de données (auto-détecté via df sinon)
#    -h|--help          affiche cette aide
# =============================================================================
set -uo pipefail

KIT_VERSION="1.0"
WARNS=0
SCRIPT_HOSTNAME="$(hostname 2>/dev/null || printf 'unknown')"
DATA_DEVICE=""

info()  { printf 'INFO  %s\n' "$*"; }
warn()  { WARNS=$((WARNS + 1)); printf 'WARN  %s\n' "$*" >&2; }
die()   { printf 'ERROR %s\n' "$*" >&2; exit 1; }
usage_error() { printf 'ERROR %s\n' "$*" >&2; printf 'try: bash %s --help\n' "$0" >&2; exit 2; }

json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\010\013-\037'
}

write_absent() {
  printf '{"_family":"%s","_present":false,"_reason":"%s"}\n' \
    "$(json_escape "$2")" "$(json_escape "$3")" > "$1"
}

utc_now() {
  if [[ -n "${BLITZCOST_NOW:-}" ]]; then printf '%s' "$BLITZCOST_NOW"; else date -u +%Y-%m-%dT%H:%M:%SZ; fi
}

one_line() { tr -d '\n\r' | sed 's/  */ /g'; }

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
OUT=""
DATA_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)      [[ $# -ge 2 ]] || usage_error "option $1 needs a value"; OUT="${2:-}"; shift 2 ;;
    --data-dir) [[ $# -ge 2 ]] || usage_error "option $1 needs a value"; DATA_DIR="${2:-}"; shift 2 ;;
    -h|--help)  sed -n '2,21p' "$0"; exit 0 ;;
    *)          usage_error "unknown option: $1" ;;
  esac
done

[[ -n "$OUT" ]] || usage_error "--out is required"
mkdir -p "$OUT" || die "cannot create output directory: $OUT"

NOW="$(utc_now)"

# ---------------------------------------------------------------------------
# V1 — Probe des outils disponibles
# ---------------------------------------------------------------------------
info "V1: probing tool availability"

probe_cmd() {
  local var="$1" name="$2" cmd="$3"
  if command -v "$cmd" >/dev/null 2>&1; then
    printf '"%s":{"_available":true,"_source":"command -v %s"}' "$name" "$cmd"
  else
    printf '"%s":{"_available":false,"_reason":"not installed"}' "$name"
  fi
}

probe_sar() {
  if ! command -v sar >/dev/null 2>&1; then
    printf '"sar":{"_available":false,"_available_sysstat":false,"_reason":"sysstat not installed"}'
    return
  fi
  # Check if sar collection is active (sadc running or sa data exists)
  local sar_active=""
  if pgrep -x "sadc" >/dev/null 2>&1; then
    sar_active="true"
  elif [[ -d /var/log/sa ]] && ls /var/log/sa/sa[0-9]* >/dev/null 2>&1; then
    sar_active="true"
  else
    sar_active="false"
  fi
  if [[ "$sar_active" == "true" ]]; then
    printf '"sar":{"_available":true,"_available_sysstat":true,"_source":"command -v sar; sadc running or /var/log/sa populated"}'
  else
    printf '"sar":{"_available":false,"_available_sysstat":true,"_reason":"installed but daemon off (sadc not running, no sa data)"}'
  fi
}

probe_os_release() {
  if [[ -f /etc/os-release ]]; then
    printf '"os_release":{"_available":true,"_source":"/etc/os-release"}'
  else
    printf '"os_release":{"_available":false,"_reason":"/etc/os-release not found"}'
  fi
}

TOOL_PROBE="$OUT/tool_probe.json"
{
  printf '{\n'
  printf '"_meta":{"family":"tool_probe","kit":"blitzcost-collect","kit_version":"%s","tier":"T4","collected_at":"%s","hostname":"%s"},\n' \
    "$(json_escape "$KIT_VERSION")" "$(json_escape "$NOW")" "$(json_escape "$SCRIPT_HOSTNAME")"
  probe_cmd "vmstat" "vmstat" "vmstat"; printf ',\n'
  probe_cmd "iostat" "iostat" "iostat"; printf ',\n'
  probe_cmd "mpstat" "mpstat" "mpstat"; printf ',\n'
  probe_cmd "free" "free" "free"; printf ',\n'
  probe_cmd "numactl" "numactl" "numactl"; printf ',\n'
  probe_sar; printf ',\n'
  probe_os_release
  printf '\n}\n'
} > "$TOOL_PROBE"
info "V1: tool_probe.json written to $TOOL_PROBE"

# ---------------------------------------------------------------------------
# V2 — Collecte vm_os
# ---------------------------------------------------------------------------
info "V2: collecting vm_os data"

# --- helpers for reading /proc / sys files ---
read_sys() {
  local f="$1"
  if [[ -r "$f" ]]; then
    cat "$f" 2>/dev/null || true
  fi
}

read_sys_val() {
  local f="$1"
  if [[ -r "$f" ]]; then
    head -c 256 "$f" 2>/dev/null | tr -d '\n\r ' || true
  fi
}

# --- Data directory → device detection ---
detect_device() {
  local dir="${1:-$(pwd)}"
  local dev=""
  dev="$(df --output=source "$dir" 2>/dev/null | tail -1 | tr -d '[:space:]')" || true
  if [[ -z "$dev" ]] || [[ "$dev" == "$dir" ]]; then
    dev="$(df "$dir" 2>/dev/null | tail -1 | awk '{print $1}')" || true
  fi
  # Some df output gives mapper names like /dev/dm-0 — we want the short basename for /sys/block
  if [[ -n "$dev" ]]; then
    # Resolve symlinks for dm/device-mapper
    local real_dev=""
    real_dev="$(readlink -f "$dev" 2>/dev/null)" || true
    # Take the basename
    if [[ -n "$real_dev" ]]; then
      # For /dev/mapper/vg-lv → dm-X, use that
      # For /dev/nvme0n1p1 → strip partition → nvme0n1
      # For /dev/sda1 → sda
      basename "$real_dev" | sed 's/[0-9]*$//'
    else
      basename "$dev" | sed 's/[0-9]*$//'
    fi
  fi
}

# --- RAM ---
collect_ram() {
  local total used avail
  if command -v free >/dev/null 2>&1; then
    read -r _ total used _ _ _ avail _ <<< "$(free -b 2>/dev/null | tail -2 | head -1)"
    printf '"ram":{"total_bytes":%s,"used_bytes":%s,"available_bytes":%s,"source":"free -b"}' \
      "${total:-null}" "${used:-null}" "${avail:-null}"
  elif [[ -r /proc/meminfo ]]; then
    total="$(awk '/^MemTotal:/{print $2*1024}' /proc/meminfo)"
    avail="$(awk '/^MemAvailable:/{print $2*1024}' /proc/meminfo)"
    printf '"ram":{"total_bytes":%s,"available_bytes":%s,"source":"/proc/meminfo"}' \
      "${total:-null}" "${avail:-null}"
  else
    printf '"ram":{"_available":false,"_reason":"free not installed and /proc/meminfo not readable"}'
  fi
}

# --- CPU ---
collect_cpu() {
  local count load1 load5 load15 model governor
  count="$(nproc 2>/dev/null || awk '/^processor/{n++} END{print n+0}' /proc/cpuinfo 2>/dev/null || printf 'null')"
  if command -v mpstat >/dev/null 2>&1; then
    local mp
    mp="$(mpstat 1 1 2>/dev/null | tail -1)" || true
    if [[ -n "$mp" ]]; then
      read -r _ _ _ _ _ _ _ _ _ _ _ usr _ <<< "$mp"
    fi
  fi
  if [[ -r /proc/loadavg ]]; then
    read -r load1 load5 load15 _ <<< "$(head -1 /proc/loadavg)"
  fi
  model="$(read_sys_val /proc/cpuinfo | grep -m1 '^model name' | cut -d: -f2- | sed 's/^ *//' | one_line || true)"
  [[ -z "$model" ]] && model="$(lscpu 2>/dev/null | grep 'Model name:' | cut -d: -f2- | one_line || true)"
  # CPU governor
  local gov_file
  gov_file="$(ls /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null | head -1)"
  if [[ -n "$gov_file" ]]; then
    governor="$(read_sys_val "$gov_file")"
  else
    governor="$(ls /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | head -1 | xargs cat 2>/dev/null || true)"
  fi

  printf '"cpu":{'
  printf '"count":%s' "${count:-0}"
  printf ',"load_1":%s' "${load1:-null}"
  printf ',"load_5":%s' "${load5:-null}"
  printf ',"load_15":%s' "${load15:-null}"
  printf ',"model":"%s"' "$(json_escape "${model:-unknown}")"
  printf ',"governor":"%s"' "$(json_escape "${governor:-unknown}")"
  printf ',"source":"nproc + /proc/loadavg + lscpu"}'
}

# --- Disk ---
collect_disk() {
  local dev="$1"
  local rs ws await util
  if command -v iostat >/dev/null 2>&1 && [[ -n "$dev" ]]; then
    local io
    io="$(iostat -dx 1 1 2>/dev/null | awk -v d="$dev" '$1==d {print}')" || true
    if [[ -n "$io" ]]; then
      read -r _ rs ws _ _ await _ _ util <<< "$io"
    fi
  fi
  if [[ -n "$dev" ]] && [[ -z "$rs" ]] && [[ -r /proc/diskstats ]]; then
    # Fallback to /proc/diskstats (field 4=reads, 6=reads sectors, 8=writes, 10=writes sectors)
    local line
    line="$(grep -E " $dev " /proc/diskstats | head -1)" || true
    if [[ -n "$line" ]]; then
      read -r _ _ _ rdone _ rsectors _ wdone _ wsectors _ _ _ _ _ _ <<< "$line"
      rs="${rdone:-null}"
      ws="${wdone:-null}"
    fi
  fi
  printf '"disk":[{"device":"%s",' "$(json_escape "${dev:-unknown}")"
  printf '"r_s":%s,"w_s":%s,"await":%s,"pct_util":%s' \
    "${rs:-null}" "${ws:-null}" "${await:-null}" "${util:-null}"
  printf ',"source":"%s"}]' "$(if [[ -n "$rs" ]] && [[ -n "$dev" ]]; then
    if command -v iostat >/dev/null 2>&1; then printf 'iostat -dx 1 1'; else printf '/proc/diskstats'; fi
  else printf 'no disk data available'; fi)"
}

# --- OS ---
collect_os() {
  local name vid kernel
  if [[ -r /etc/os-release ]]; then
    name="$(grep -oP '^NAME="?\K[^"]+' /etc/os-release | head -1 || true)"
    vid="$(grep -oP '^VERSION_ID="?\K[^"]+' /etc/os-release | head -1 || true)"
  fi
  kernel="$(uname -r 2>/dev/null || true)"
  printf '"os":{"name":"%s","version_id":"%s","kernel":"%s"}' \
    "$(json_escape "${name:-unknown}")" "$(json_escape "${vid:-unknown}")" "$(json_escape "${kernel:-unknown}")"
}

# --- Kernel parameters ---
collect_kernel() {
  local io_uring thp_enabled thp_defrag swappiness dirty_ratio dirty_bg overcommit \
    zone_reclaim max_map aio_max huge_total huge_free readahead io_sched
  local dev="$1"

  io_uring="$(read_sys_val /proc/sys/kernel/io_uring_disabled)"
  [[ -z "$io_uring" ]] && io_uring="null" || io_uring="$io_uring"

  thp_enabled="$(read_sys_val /sys/kernel/mm/transparent_hugepage/enabled | sed 's/\[\(.*\)\]/\1/' || true)"
  [[ -z "$thp_enabled" ]] && thp_enabled="null"

  thp_defrag="$(read_sys_val /sys/kernel/mm/transparent_hugepage/defrag | sed 's/\[\(.*\)\]/\1/' || true)"
  [[ -z "$thp_defrag" ]] && thp_defrag="null"

  swappiness="$(read_sys_val /proc/sys/vm/swappiness)"
  [[ -z "$swappiness" ]] && swappiness="null"

  dirty_ratio="$(read_sys_val /proc/sys/vm/dirty_ratio)"
  [[ -z "$dirty_ratio" ]] && dirty_ratio="null"

  dirty_bg="$(read_sys_val /proc/sys/vm/dirty_background_ratio)"
  [[ -z "$dirty_bg" ]] && dirty_bg="null"

  overcommit="$(read_sys_val /proc/sys/vm/overcommit_memory)"
  [[ -z "$overcommit" ]] && overcommit="null"

  zone_reclaim="$(read_sys_val /proc/sys/vm/zone_reclaim_mode)"
  [[ -z "$zone_reclaim" ]] && zone_reclaim="null"

  max_map="$(read_sys_val /proc/sys/vm/max_map_count)"
  [[ -z "$max_map" ]] && max_map="null"

  aio_max="$(read_sys_val /proc/sys/fs/aio-max-nr)"
  [[ -z "$aio_max" ]] && aio_max="null"

  huge_total="$(awk '/^HugePages_Total:/{print $2}' /proc/meminfo 2>/dev/null || printf '0')"
  [[ -z "$huge_total" ]] && huge_total="null"
  huge_free="$(awk '/^HugePages_Free:/{print $2}' /proc/meminfo 2>/dev/null || printf '0')"
  [[ -z "$huge_free" ]] && huge_free="null"

  readahead="null"
  if [[ -n "$dev" ]]; then
    local block_dev="/dev/${dev}"
    if [[ -b "$block_dev" ]] && command -v blockdev >/dev/null 2>&1; then
      readahead="$(blockdev --getra "$block_dev" 2>/dev/null || printf 'null')"
    elif [[ -r "/sys/block/${dev}/queue/read_ahead_kb" ]]; then
      readahead="$(($(read_sys_val "/sys/block/${dev}/queue/read_ahead_kb") * 2))"  # KB → sectors (512B)
    fi
  fi
  [[ -z "$readahead" ]] && readahead="null"

  io_sched="null"
  if [[ -n "$dev" ]] && [[ -r "/sys/block/${dev}/queue/scheduler" ]]; then
    io_sched="$(read_sys_val "/sys/block/${dev}/queue/scheduler" | sed 's/\[\(.*\)\]/\1/' || true)"
  fi
  [[ -z "$io_sched" ]] && io_sched="null"

  printf '"kernel":{\n'
  printf ' "io_uring_disabled":%s,\n' "$io_uring"
  printf ' "thp":{"enabled":"%s","defrag":"%s"},\n' "$(json_escape "$thp_enabled")" "$(json_escape "$thp_defrag")"
  printf ' "vm":{"swappiness":%s,"dirty_ratio":%s,"dirty_background_ratio":%s,"overcommit_memory":%s,"zone_reclaim_mode":%s,"max_map_count":%s},\n' \
    "$swappiness" "$dirty_ratio" "$dirty_bg" "$overcommit" "$zone_reclaim" "$max_map"
  printf ' "fs":{"aio_max_nr":%s},\n' "$aio_max"
  printf ' "hugepages":{"total":%s,"free":%s,"source":"/proc/meminfo"},\n' "$huge_total" "$huge_free"
  printf ' "readahead":%s,\n' "$readahead"
  printf ' "io_scheduler":"%s"\n' "$(json_escape "$io_sched")"
  printf '}'
}

# --- assemble vm_os.json ---
DATA_DEVICE="$(detect_device "${DATA_DIR:-$(pwd)}")"
info "V2: detected data device = ${DATA_DEVICE:-unknown}"

VM_OS="$OUT/vm_os.json"
{
  printf '{\n'
  printf '"_meta":{"family":"vm_os","kit":"blitzcost-collect","kit_version":"%s","tier":"T4",' "$(json_escape "$KIT_VERSION")"
  printf '"collected_at":"%s","hostname":"%s","data_device":"%s"},\n' \
    "$(json_escape "$NOW")" "$(json_escape "$SCRIPT_HOSTNAME")" "$(json_escape "${DATA_DEVICE:-unknown}")"
  collect_ram; printf ',\n'
  collect_cpu; printf ',\n'
  collect_disk "${DATA_DEVICE:-}"; printf ',\n'
  collect_os; printf ',\n'
  collect_kernel "${DATA_DEVICE:-}"
  printf '\n}\n'
} > "$VM_OS"
info "V2: vm_os.json written to $VM_OS"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
if (( WARNS > 0 )); then
  printf 'WARN  %s warning(s) above: this collection is NOT clean\n' "$WARNS" >&2
else
  info "collection clean (0 warnings)"
fi
exit 0
