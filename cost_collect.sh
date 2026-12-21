#!/usr/bin/env bash
# =============================================================================
#  blitzcost-collect / cost_collect.sh — zero-knowledge inventory + aggregated
#  metrics collector for the Blitz cost line (tier T4).
#
#  What it does
#    Produces ONE bundle directory  blitzcost_audit_<provider>_<UTC>/  holding an
#    inventory of the database fleet and aggregated metrics, in the shared Blitz
#    bundle contract (blitz-common): one JSON per family, a family that could not
#    be collected is DECLARED {"_present": false, "_reason": "..."}, SHA256SUMS,
#    and manifest.json written LAST.
#
#  What it never does (Iron Rule R1)
#    No data, no secrets, no tags, no environment variables, no ConfigMaps/Secrets.
#    Every field that leaves the cloud API is chosen by an explicit WHITELIST
#    (an aws --query projection, a kubectl jsonpath, a CSV column list): there is
#    no "dump everything then filter". It never writes to your cloud/cluster and
#    never issues a purchase or a change; read-only calls only (see
#    docs/iam-readonly-policy.json).
#
#  Dependencies on the client (R2): bash + the `aws` CLI (aws mode) or `kubectl`
#  (k8s mode). No jq, no Python, no agent, nothing is installed.
#
#  Usage
#    bash cost_collect.sh --provider aws --region R [--profile P] [--days 14]
#                         [--with-ec2] --out DIR
#    bash cost_collect.sh --provider manual --inventory FILE.csv --out DIR
#    bash cost_collect.sh --provider k8s [--context C] [--namespace N] --out DIR
#
#  Options
#    --provider aws|manual|k8s   what to collect (required)
#    --region R                  AWS region (aws)
#    --profile P                 AWS CLI profile (aws)
#    --days N                    CloudWatch window, 1..60, default 14 (aws)
#    --with-ec2                  also collect EC2 instances + EBS volumes (aws)
#    --inventory FILE            CSV described in docs/INVENTORY-FORMAT.md (manual)
#    --context C / --namespace N kubectl context / namespace (k8s; default: all namespaces)
#    --out DIR                   parent directory of the bundle (required)
#    -h, --help                  this text
#
#  Exit code: 0 = collected (check the output for WARN lines: a clean run has none),
#             1 = fatal error (no manifest.json is written: a killed collection),
#             2 = usage error.
#  Test hook: BLITZCOST_NOW=<ISO UTC> pins the clock (deterministic fixtures).
# =============================================================================
set -uo pipefail

KIT_VERSION="1.0"
WARNS=0

# --- logging -----------------------------------------------------------------
info() { printf 'INFO  %s\n' "$*"; }
warn() { WARNS=$((WARNS + 1)); printf 'WARN  %s\n' "$*" >&2; }
die()  { printf 'ERROR %s\n' "$*" >&2; exit 1; }
usage_error() { printf 'ERROR %s\n' "$*" >&2; printf 'try: bash %s --help\n' "$0" >&2; exit 2; }

# --- small helpers -------------------------------------------------------------

# Escape a string for inclusion between JSON double quotes (backslash, quote, control chars).
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\010\013-\037'
}

# Current UTC time (ISO-8601), or the BLITZCOST_NOW test hook.
utc_now() { if [[ -n "${BLITZCOST_NOW:-}" ]]; then printf '%s' "$BLITZCOST_NOW"; else date -u +%Y-%m-%dT%H:%M:%SZ; fi; }

# UTC time N days before utc_now (GNU date, falling back to BSD date).
utc_minus_days() {
  local now_iso="$1" days="$2"
  date -u -d "$now_iso -$days days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
    || date -u -j -v-"${days}"d -f %Y-%m-%dT%H:%M:%SZ "$now_iso" +%Y-%m-%dT%H:%M:%SZ
}

# sha256 of a file, hex only (sha256sum on Linux, shasum on macOS).
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# A file/scope name made of safe characters only.
sanitize_scope() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'; }

# Collapse a multi-line JSON document to one line (JSON strings never hold raw newlines).
one_line() { tr -d '\n' | sed -e 's/  */ /g'; }

# Write a declared-absent family file.
write_absent() {  # <file> <family> <reason>
  printf '{"_family":"%s","_present":false,"_reason":"%s"}\n' \
    "$(json_escape "$2")" "$(json_escape "$3")" > "$1"
}

# --- argument parsing -----------------------------------------------------------
PROVIDER=""; REGION=""; PROFILE=""; DAYS=14; WITH_EC2=0
INVENTORY=""; KCONTEXT=""; NAMESPACE=""; OUT=""

while [[ $# -gt 0 ]]; do
  # every option except these flags takes a value: refuse a dangling one (shift 2 would loop forever)
  case "$1" in
    --with-ec2|-h|--help) ;;
    *) [[ $# -ge 2 ]] || usage_error "option $1 needs a value" ;;
  esac
  case "$1" in
    --provider)  PROVIDER="${2:-}"; shift 2 ;;
    --region)    REGION="${2:-}"; shift 2 ;;
    --profile)   PROFILE="${2:-}"; shift 2 ;;
    --days)      DAYS="${2:-}"; shift 2 ;;
    --with-ec2)  WITH_EC2=1; shift ;;
    --inventory) INVENTORY="${2:-}"; shift 2 ;;
    --context)   KCONTEXT="${2:-}"; shift 2 ;;
    --namespace) NAMESPACE="${2:-}"; shift 2 ;;
    --out)       OUT="${2:-}"; shift 2 ;;
    -h|--help)   sed -n '2,45p' "$0"; exit 0 ;;
    *)           usage_error "unknown option: $1" ;;
  esac
done

[[ -n "$PROVIDER" ]] || usage_error "--provider is required (aws|manual|k8s)"
[[ -n "$OUT" ]]      || usage_error "--out is required"
case "$PROVIDER" in aws|manual|k8s) ;; *) usage_error "unknown provider: $PROVIDER (aws|manual|k8s)" ;; esac
[[ "$DAYS" =~ ^[0-9]+$ ]] && (( DAYS >= 1 && DAYS <= 60 )) \
  || usage_error "--days must be 1..60 (CloudWatch returns at most 1440 datapoints per call: 60 d x 24 h)"
if [[ "$PROVIDER" == "aws" ]]; then
  [[ -n "$REGION" ]] || usage_error "--region is required for --provider aws"
  [[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]] || usage_error "invalid region: $REGION"
fi
if [[ "$PROVIDER" == "manual" ]]; then
  [[ -n "$INVENTORY" ]] || usage_error "--inventory FILE is required for --provider manual"
  [[ -f "$INVENTORY" ]] || die "inventory file not found: $INVENTORY"
fi

NOW="$(utc_now)"
STAMP="$(printf '%s' "$NOW" | tr -d ':-')"          # 20261219T123456Z
BUNDLE="$OUT/blitzcost_audit_${PROVIDER}_${STAMP}"
[[ -e "$BUNDLE" ]] && die "bundle directory already exists: $BUNDLE"
mkdir -p "$BUNDLE" || die "cannot create $BUNDLE"

# Families written so far, as manifest fragments:  name|file|present|reason
FAMILIES=()
add_family() { FAMILIES+=("$1|$2|$3|${4:-}"); }

SCOPE=""; HOST_LABEL=""; CLI_VERSION=""; DBS_JSON=""

# =============================================================================
#  AWS mode
# =============================================================================
# Read-only calls through the aws CLI. Every projection below is a WHITELIST.
AWS_BASE=()
aws_json() { "${AWS_BASE[@]}" "$@" --output json --no-cli-pager; }
aws_text() { "${AWS_BASE[@]}" "$@" --output text --no-cli-pager; }

# Aggregated statistic of one CloudWatch metric over the window, evaluated by the
# aws CLI itself (JMESPath avg/min/max/sum): no raw datapoint is stored.
#   cw_stats <dimension-name> <dimension-value> <metric>
cw_stats() {
  aws_json cloudwatch get-metric-statistics --namespace AWS/RDS --metric-name "$3" \
    --dimensions "Name=$1,Value=$2" --start-time "$START" --end-time "$END" \
    --period 3600 --statistics Average Minimum Maximum \
    --query '{avg: avg(Datapoints[].Average), min: min(Datapoints[].Minimum), max: max(Datapoints[].Maximum), datapoints: length(Datapoints)}' \
    | one_line || printf 'null'
}
# Worst hourly p95 over the window (CloudWatch allows Statistics OR ExtendedStatistics, not both).
cw_p95() {
  aws_json cloudwatch get-metric-statistics --namespace AWS/RDS --metric-name "$3" \
    --dimensions "Name=$1,Value=$2" --start-time "$START" --end-time "$END" \
    --period 3600 --extended-statistics p95 \
    --query '{p95_worst_hour: max(Datapoints[].ExtendedStatistics.p95), datapoints: length(Datapoints)}' \
    | one_line || printf 'null'
}
# Sum of a counter metric over the window (Aurora billed I/O).
cw_sum() {
  aws_json cloudwatch get-metric-statistics --namespace AWS/RDS --metric-name "$3" \
    --dimensions "Name=$1,Value=$2" --start-time "$START" --end-time "$END" \
    --period 3600 --statistics Sum \
    --query '{sum: sum(Datapoints[].Sum), datapoints: length(Datapoints)}' \
    | one_line || printf 'null'
}

collect_aws() {
  command -v aws >/dev/null 2>&1 || die "the aws CLI is not installed or not on PATH"
  CLI_VERSION="$(aws --version 2>&1 | head -1 | cut -d' ' -f1 | tr -d '\n' | tr -c 'A-Za-z0-9./_-' '_')"
  [[ -n "$CLI_VERSION" ]] || CLI_VERSION="aws-cli/unknown"
  AWS_BASE=(aws --region "$REGION")
  [[ -n "$PROFILE" ]] && AWS_BASE+=(--profile "$PROFILE")

  SCOPE="aws-$REGION"
  HOST_LABEL="aws:$REGION"
  END="$NOW"; START="$(utc_minus_days "$NOW" "$DAYS")"
  info "AWS region=$REGION window=$START .. $END (${DAYS} d, hourly)"

  # ---- inventory: RDS instances (whitelisted fields; no tags, no endpoint, no usernames) ----
  local instances clusters sec_instances sec_groups sg_ids
  instances="$(aws_json rds describe-db-instances --query \
    'DBInstances[].{id: DBInstanceIdentifier, class: DBInstanceClass, engine: Engine, engine_version: EngineVersion, status: DBInstanceStatus, multi_az: MultiAZ, cluster_id: DBClusterIdentifier, storage_type: StorageType, allocated_gb: AllocatedStorage, iops: Iops, storage_throughput: StorageThroughput, engine_lifecycle_support: EngineLifecycleSupport, availability_zone: AvailabilityZone}')" \
    || die "rds:DescribeDBInstances failed (check credentials / region / IAM policy)"
  clusters="$(aws_json rds describe-db-clusters --query \
    'DBClusters[].{id: DBClusterIdentifier, engine: Engine, engine_version: EngineVersion, status: Status, multi_az: MultiAZ, storage_type: StorageType, io_optimized: StorageType == `"aurora-iopt1"`, allocated_gb: AllocatedStorage, iops: Iops, engine_lifecycle_support: EngineLifecycleSupport, members: DBClusterMembers[].DBInstanceIdentifier}')" \
    || die "rds:DescribeDBClusters failed (check credentials / region / IAM policy)"

  # ---- os_security managed part (Bundle S, dehors l'instance, read-only) ----
  # Whitelist ONLY: publicly_accessible flag, security group ids, db port, sg
  # ingress cidrs + from/to ports. No tags, no endpoint address, no username,
  # no parameter values. TLS enforcement is NOT part of describe-db-instances:
  # the engine marks it NA unless a manual bundle field declares it (R1).
  sec_instances="$(aws_json rds describe-db-instances --query \
    'DBInstances[].{id: DBInstanceIdentifier, engine: Engine, port: Endpoint.Port, publicly_accessible: PubliclyAccessible, security_group_ids: VpcSecurityGroups[].VpcSecurityGroupId}')" \
    || sec_instances=""
  sec_instances="$(one_line <<< "$sec_instances")"
  sec_groups=""
  if [[ -n "$sec_instances" ]]; then
    sg_ids="$(aws_text rds describe-db-instances --query 'DBInstances[].VpcSecurityGroups[].VpcSecurityGroupId' 2>/dev/null \
      | tr '\t' '\n' | grep -E '^sg-[0-9a-f]{8,}$' | sort -u | tr '\n' ' ')" || true
    sg_ids="$(printf '%s' "$sg_ids" | tr -s ' ' | sed -e 's/^ //' -e 's/ $//')"
    if [[ -n "$sg_ids" ]]; then
      # shellcheck disable=SC2086
      sec_groups="$(aws_json ec2 describe-security-groups --group-ids $sg_ids --query \
        'SecurityGroups[].{group_id: GroupId, rules: IpPermissions[].{from_port: FromPort, to_port: ToPort, cidrs: IpRanges[].CidrIp, ipv6_cidrs: Ipv6Ranges[].CidrIpv6}}' \
        | one_line)" || sec_groups=""
    fi
  fi

  {
    printf '{\n"_meta": {"family":"inventory","kit":"blitzcost-collect","kit_version":"%s","tier":"T4","provider":"aws","region":"%s",\n' "$KIT_VERSION" "$REGION"
    printf ' "whitelist":"rds describe-db-instances: id,class,engine,engine_version,status,multi_az,cluster_id,storage_type,allocated_gb,iops,storage_throughput,engine_lifecycle_support,availability_zone; rds describe-db-clusters: id,engine,engine_version,status,multi_az,storage_type,io_optimized,allocated_gb,iops,engine_lifecycle_support,members",\n'
    printf ' "excluded":"tags, endpoints, master username, passwords, KMS keys, parameter values (R1)",\n'
    printf ' "collected_at":"%s"},\n' "$NOW"
    printf '"rds_instances": %s,\n"rds_clusters": %s\n}\n' "$instances" "$clusters"
  } > "$BUNDLE/inventory_$SCOPE.json"
  add_family inventory "inventory_$SCOPE.json" true

  # ---- metrics: aggregated per instance / cluster over the window ----
  local ids cluster_ids id metric first_inst first_met
  ids="$(aws_text rds describe-db-instances --query 'DBInstances[].DBInstanceIdentifier')" \
    || die "rds:DescribeDBInstances (ids) failed"
  cluster_ids="$(aws_text rds describe-db-clusters --query 'DBClusters[?starts_with(Engine, `"aurora"`)].DBClusterIdentifier')" \
    || die "rds:DescribeDBClusters (ids) failed"

  local mfile="$BUNDLE/metrics_$SCOPE.json" metrics_ok=1
  {
    printf '{\n"_meta": {"family":"metrics","namespace":"AWS/RDS","period_seconds":3600,"window_days":%s,"start":"%s","end":"%s",\n' "$DAYS" "$START" "$END"
    printf ' "aggregation":"computed by the aws CLI (JMESPath avg/min/max/sum over hourly datapoints); no raw datapoint is stored",\n'
    printf ' "p95_method":"p95_worst_hour = maximum over the window of the hourly CloudWatch p95 (conservative: never below the true window p95)",\n'
    printf ' "units":{"CPUUtilization":"Percent","FreeableMemory":"Bytes","ReadIOPS":"Count/Second","WriteIOPS":"Count/Second","ReadThroughput":"Bytes/Second","WriteThroughput":"Bytes/Second","DatabaseConnections":"Count","FreeStorageSpace":"Bytes","ReadLatency":"Seconds","WriteLatency":"Seconds","ReplicaLag":"Seconds","VolumeReadIOPs":"Count (billed I/O per period)","VolumeWriteIOPs":"Count (billed I/O per period)","VolumeBytesUsed":"Bytes"}},\n'
    printf '"instances": ['
    first_inst=1
    for id in $ids; do
      [[ "$id" =~ ^[A-Za-z0-9._:-]+$ ]] || { warn "skipping instance with unexpected identifier characters"; continue; }
      (( first_inst )) || printf ','
      first_inst=0
      printf '\n {"id":"%s","metrics":{' "$id"
      first_met=1
      for metric in CPUUtilization FreeableMemory ReadIOPS WriteIOPS ReadThroughput WriteThroughput DatabaseConnections FreeStorageSpace ReadLatency WriteLatency ReplicaLag; do
        (( first_met )) || printf ','
        first_met=0
        printf '\n  "%s":{"stats":%s' "$metric" "$(cw_stats DBInstanceIdentifier "$id" "$metric")"
        case "$metric" in
          CPUUtilization|ReadIOPS|WriteIOPS) printf ',"p95":%s' "$(cw_p95 DBInstanceIdentifier "$id" "$metric")" ;;
        esac
        printf '}'
      done
      printf '\n }}'
    done
    printf '\n],\n"clusters": ['
    first_inst=1
    for id in $cluster_ids; do
      [[ "$id" =~ ^[A-Za-z0-9._:-]+$ ]] || { warn "skipping cluster with unexpected identifier characters"; continue; }
      (( first_inst )) || printf ','
      first_inst=0
      printf '\n {"id":"%s","metrics":{\n  "VolumeReadIOPs":%s,\n  "VolumeWriteIOPs":%s,\n  "VolumeBytesUsed":{"stats":%s}}}' "$id" \
        "$(cw_sum DBClusterIdentifier "$id" VolumeReadIOPs)" "$(cw_sum DBClusterIdentifier "$id" VolumeWriteIOPs)" \
        "$(cw_stats DBClusterIdentifier "$id" VolumeBytesUsed)"
    done
    printf '\n]\n}\n'
  } > "$mfile" || metrics_ok=0
  if (( metrics_ok )) && json_shape_ok "$mfile" \
     && ! grep -Eq '"(stats|p95|VolumeReadIOPs|VolumeWriteIOPs)":null' "$mfile"; then
    add_family metrics "metrics_$SCOPE.json" true
  else
    warn "CloudWatch metrics could not be collected (cloudwatch:GetMetricStatistics denied?)"
    write_absent "$mfile" metrics "cloudwatch:GetMetricStatistics call failed"
    add_family metrics "metrics_$SCOPE.json" false "cloudwatch:GetMetricStatistics call failed"
  fi

  # ---- os_security family (Bundle S — managed, dehors l'instance) ----
  if [[ -n "$sec_instances" ]]; then
    {
      printf '{\n'
      printf ' "_meta": {"family":"os_security","kit":"blitzcost-collect","kit_version":"%s","tier":"T4","provider":"aws","region":"%s","collected_at":"%s","mode":"managed"},\n' "$KIT_VERSION" "$REGION" "$NOW"
      printf ' "self": {"_present": false, "_reason": "aws mode: no host filesystem measured (run vm_os_security.sh on self-managed hosts)"},\n'
      printf ' "managed": {\n'
      printf '  "_present": true,\n'
      printf '  "whitelist":"rds describe-db-instances: id,engine,port,publicly_accessible,vpc security group ids; ec2 describe-security-groups: group_id, from/to port, ipv4/ipv6 cidrs (read-only)",\n'
      printf '  "excluded":"tags, endpoint addresses, usernames, passwords, KMS keys, parameter values (R1)",\n'
      printf '  "note":"TLS enforced is not part of describe-db-instances (R1 keeps parameter values out): the engine reports it NA unless a manual bundle field declares it",\n'
      printf '  "instances": %s,\n' "$sec_instances"
      printf '  "security_groups": %s\n' "${sec_groups:-[]}"
      printf ' }\n}\n'
    } > "$BUNDLE/os_security.json"
    add_family os_security os_security.json true
  else
    warn "RDS security metadata could not be collected (rds:DescribeDBInstances security projection failed)"
    write_absent "$BUNDLE/os_security.json" os_security "rds:DescribeDBInstances security projection failed"
    add_family os_security os_security.json false "rds:DescribeDBInstances security projection failed"
  fi
  if [[ -n "$sec_instances" && -z "$sec_groups" ]]; then
    warn "security group ingress rules not collected (ec2:DescribeSecurityGroups denied or no security group attached)"
  fi

  # ---- optional EC2 / EBS families ----
  if (( WITH_EC2 )); then
    local ec2 ebs
    if ec2="$(aws_json ec2 describe-instances --query \
        'Reservations[].Instances[].{id: InstanceId, type: InstanceType, state: State.Name, availability_zone: Placement.AvailabilityZone, architecture: Architecture, platform: PlatformDetails}')"; then
      printf '{\n"_meta": {"family":"ec2_instances","whitelist":"id,type,state,availability_zone,architecture,platform","excluded":"tags, user data, key names, IP addresses, security groups (R1)","collected_at":"%s"},\n"instances": %s\n}\n' \
        "$NOW" "$ec2" > "$BUNDLE/ec2_instances.json"
      add_family ec2_instances ec2_instances.json true
    else
      warn "ec2:DescribeInstances failed"
      write_absent "$BUNDLE/ec2_instances.json" ec2_instances "ec2:DescribeInstances call failed"
      add_family ec2_instances ec2_instances.json false "ec2:DescribeInstances call failed"
    fi
    if ebs="$(aws_json ec2 describe-volumes --query \
        'Volumes[].{id: VolumeId, type: VolumeType, size_gb: Size, iops: Iops, throughput: Throughput, state: State, availability_zone: AvailabilityZone, attached_instance: Attachments[0].InstanceId}')"; then
      printf '{\n"_meta": {"family":"ebs_volumes","whitelist":"id,type,size_gb,iops,throughput,state,availability_zone,attached_instance","excluded":"tags, KMS key ids, snapshot ids (R1)","collected_at":"%s"},\n"volumes": %s\n}\n' \
        "$NOW" "$ebs" > "$BUNDLE/ebs_volumes.json"
      add_family ebs_volumes ebs_volumes.json true
    else
      warn "ec2:DescribeVolumes failed"
      write_absent "$BUNDLE/ebs_volumes.json" ebs_volumes "ec2:DescribeVolumes call failed"
      add_family ebs_volumes ebs_volumes.json false "ec2:DescribeVolumes call failed"
    fi
  else
    write_absent "$BUNDLE/ec2_instances.json" ec2_instances "not requested (re-run with --with-ec2)"
    write_absent "$BUNDLE/ebs_volumes.json" ebs_volumes "not requested (re-run with --with-ec2)"
    add_family ec2_instances ec2_instances.json false "not requested (re-run with --with-ec2)"
    add_family ebs_volumes ebs_volumes.json false "not requested (re-run with --with-ec2)"
  fi
}

# Structural check without python/jq: the file must start with { and end with }, and must
# not contain an aws error banner. (The shared verifier does the real JSON parse.)
json_shape_ok() {
  [[ "$(head -c1 "$1")" == "{" ]] && [[ "$(tail -c 3 "$1" | tr -d '[:space:]' | tail -c1)" == "}" ]] \
    && ! grep -q 'An error occurred' "$1"
}

# =============================================================================
#  manual mode (VM / on-prem described by a human)
# =============================================================================
# CSV columns (header required, see docs/INVENTORY-FORMAT.md):
#   name,vcpu,ram_gb,disk_gb,monthly_cost,currency[,cpu_p95_pct,ram_used_pct,engine,engine_version]
# Every number is DECLARED by a human: the engine labels it DECLARE, never MESURE.
collect_manual() {
  CLI_VERSION="manual"
  local base; base="$(sanitize_scope "$(basename "$INVENTORY" .csv)")"
  SCOPE="manual-$base"
  HOST_LABEL="manual:$base"
  info "manual inventory: $INVENTORY"

  local line n=0 first=1 header
  local name vcpu ram disk cost cur cpu ram_used eng engv
  header="$(head -1 "$INVENTORY" | tr -d '\r')"
  [[ "$header" == name,vcpu,ram_gb,disk_gb,monthly_cost,currency* ]] \
    || die "inventory header must start with: name,vcpu,ram_gb,disk_gb,monthly_cost,currency"
  {
    printf '{\n"_meta": {"family":"inventory","kit":"blitzcost-collect","kit_version":"%s","tier":"T4","provider":"manual","label":"DECLARE",\n' "$KIT_VERSION"
    printf ' "note":"every figure below was typed by a human; none is measured",\n'
    printf ' "field_semantics":"name: identifier; vcpu: cores; ram_gb: GiB of memory; disk_gb: GB of disk; monthly_cost: price per month as DECLARED, in the stated currency; currency: ISO-4217 code; cpu_p95_pct and ram_used_pct: declared utilisation 0-100 or null; engine and engine_version: optional free text; label: always DECLARE (never MESURE)",\n'
    printf ' "collected_at":"%s"},\n"vms": [' "$NOW"
    while IFS=, read -r name vcpu ram disk cost cur cpu ram_used eng engv; do
      n=$((n + 1))
      cur="${cur%$'\r'}"; engv="${engv%$'\r'}"
      [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || { warn "line $((n + 1)): invalid name, row skipped"; continue; }
      local f
      for f in "$vcpu" "$ram" "$disk" "$cost"; do
        [[ "$f" =~ ^[0-9]+([.][0-9]+)?$ ]] || { warn "line $((n + 1)) ($name): non-numeric field '$f', row skipped"; continue 2; }
      done
      for f in "$cpu" "$ram_used"; do
        [[ -z "$f" || "$f" =~ ^[0-9]+([.][0-9]+)?$ ]] || { warn "line $((n + 1)) ($name): non-numeric utilisation '$f', row skipped"; continue 2; }
      done
      [[ "$cur" =~ ^[A-Z]{3}$ ]] || { warn "line $((n + 1)) ($name): currency must be a 3-letter code, row skipped"; continue; }
      (( first )) || printf ','
      first=0
      printf '\n {"name":"%s","vcpu":%s,"ram_gb":%s,"disk_gb":%s,"monthly_cost":%s,"currency":"%s","cpu_p95_pct":%s,"ram_used_pct":%s,"engine":"%s","engine_version":"%s","label":"DECLARE"}' \
        "$name" "$vcpu" "$ram" "$disk" "$cost" "$cur" "${cpu:-null}" "${ram_used:-null}" \
        "$(json_escape "${eng:-}")" "$(json_escape "${engv:-}")"
    done < <(tail -n +2 "$INVENTORY")
    printf '\n]\n}\n'
  } > "$BUNDLE/inventory_$SCOPE.json"
  add_family inventory "inventory_$SCOPE.json" true

  write_absent "$BUNDLE/metrics_$SCOPE.json" metrics "manual inventory: nothing is measured, all figures are declared"
  add_family metrics "metrics_$SCOPE.json" false "manual inventory: nothing is measured, all figures are declared"
}

# =============================================================================
#  Kubernetes mode (nodes + CloudNativePG / Postgres pods)
# =============================================================================
# Only whitelisted jsonpath fields are read: names, sizes, requests/limits, storage classes.
# Never env, envFrom, volumes, secrets, configmaps, annotations or images' pull secrets.
KUBECTL=()
kube() { "${KUBECTL[@]}" "$@"; }

# Turn a '|'-separated stream into a JSON array of objects.  psv_to_json <key1> <key2> ...
# ('|' rather than tab: bash's read collapses consecutive tabs, which would shift empty fields.)
# Everything is emitted as a JSON string (the engine parses Kubernetes quantities such as
# 500m / 4Gi itself).
psv_to_json() {
  local keys=("$@") line i first=1 fields
  printf '['
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    IFS='|' read -r -a fields <<< "$line"
    (( first )) || printf ','
    first=0
    printf '\n  {'
    for i in "${!keys[@]}"; do
      (( i )) && printf ','
      printf '"%s":"%s"' "${keys[$i]}" "$(json_escape "${fields[$i]:-}")"
    done
    printf '}'
  done
  printf '\n ]'
}

collect_k8s() {
  command -v kubectl >/dev/null 2>&1 || die "kubectl is not installed or not on PATH"
  CLI_VERSION="$(kubectl version --client 2>&1 | head -1 | sed -e 's/^Client Version: *//' | tr -d '\n' | tr -c 'A-Za-z0-9./_+-' '_')"
  [[ -n "$CLI_VERSION" ]] || CLI_VERSION="kubectl/unknown"
  KUBECTL=(kubectl)
  [[ -n "$KCONTEXT" ]] && KUBECTL+=(--context "$KCONTEXT")
  local nsflag=(--all-namespaces)
  [[ -n "$NAMESPACE" ]] && nsflag=(--namespace "$NAMESPACE")

  local ctx_label
  ctx_label="$(sanitize_scope "${KCONTEXT:-$(kubectl config current-context 2>/dev/null || echo current)}")"
  SCOPE="k8s-$ctx_label"
  HOST_LABEL="k8s:$ctx_label"
  info "kubernetes context=$ctx_label namespace=${NAMESPACE:-<all>}"

  # ---- nodes ----
  local nodes
  nodes="$(kube get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"|"}{.metadata.labels.node\.kubernetes\.io/instance-type}{"|"}{.metadata.labels.topology\.kubernetes\.io/zone}{"|"}{.status.capacity.cpu}{"|"}{.status.capacity.memory}{"|"}{.status.allocatable.cpu}{"|"}{.status.allocatable.memory}{"\n"}{end}')" \
    || die "kubectl get nodes failed (context / RBAC?)"

  # ---- CloudNativePG clusters (CRD) ----
  local cnpg="" cnpg_reason=""
  if kube get crd clusters.postgresql.cnpg.io >/dev/null 2>&1; then
    cnpg="$(kube get clusters.postgresql.cnpg.io "${nsflag[@]}" -o jsonpath='{range .items[*]}{.metadata.namespace}{"|"}{.metadata.name}{"|"}{.spec.instances}{"|"}{.spec.imageName}{"|"}{.spec.storage.size}{"|"}{.spec.storage.storageClass}{"|"}{.spec.resources.requests.cpu}{"|"}{.spec.resources.requests.memory}{"|"}{.spec.resources.limits.cpu}{"|"}{.spec.resources.limits.memory}{"\n"}{end}')" \
      || { warn "could not list CloudNativePG clusters"; cnpg_reason="listing failed"; }
  else
    cnpg_reason="CRD clusters.postgresql.cnpg.io not present in this cluster"
  fi

  # ---- Postgres pods (label cnpg.io/cluster) : requests/limits of the postgres container only ----
  local pods pvcs
  pods="$(kube get pods "${nsflag[@]}" -l cnpg.io/cluster -o jsonpath='{range .items[*]}{.metadata.namespace}{"|"}{.metadata.name}{"|"}{.metadata.labels.cnpg\.io/cluster}{"|"}{.spec.nodeName}{"|"}{.spec.containers[?(@.name=="postgres")].resources.requests.cpu}{"|"}{.spec.containers[?(@.name=="postgres")].resources.requests.memory}{"|"}{.spec.containers[?(@.name=="postgres")].resources.limits.cpu}{"|"}{.spec.containers[?(@.name=="postgres")].resources.limits.memory}{"\n"}{end}')" \
    || { warn "could not list Postgres pods"; pods=""; }
  pvcs="$(kube get pvc "${nsflag[@]}" -l cnpg.io/cluster -o jsonpath='{range .items[*]}{.metadata.namespace}{"|"}{.metadata.name}{"|"}{.metadata.labels.cnpg\.io/cluster}{"|"}{.spec.resources.requests.storage}{"|"}{.status.capacity.storage}{"|"}{.spec.storageClassName}{"\n"}{end}')" \
    || { warn "could not list PVCs"; pvcs=""; }

  {
    printf '{\n"_meta": {"family":"inventory","kit":"blitzcost-collect","kit_version":"%s","tier":"T4","provider":"k8s",\n' "$KIT_VERSION"
    printf ' "whitelist":"nodes: name,instance-type label,zone label,capacity+allocatable cpu/memory; cnpg clusters: namespace,name,instances,imageName,storage size/class,resources; pods (label cnpg.io/cluster): namespace,name,cluster,node,postgres container requests/limits; pvc: namespace,name,cluster,requested/capacity storage,storageClass",\n'
    printf ' "excluded":"env, envFrom, secrets, configmaps, annotations, volumes, images pull secrets (R1)",\n'
    printf ' "field_semantics":"every value is a string exactly as Kubernetes reports it (quantities such as 500m, 4Gi, 32780000Ki are parsed by the engine); a pod or cluster field that is not set is the empty string; nodes[].instance_type comes from the node.kubernetes.io/instance-type label and zone from topology.kubernetes.io/zone",\n'
    printf ' "collected_at":"%s"},\n' "$NOW"
    printf '"nodes": '
    printf '%s\n' "$nodes" | psv_to_json name instance_type zone capacity_cpu capacity_memory allocatable_cpu allocatable_memory
    printf ',\n"cnpg_clusters": '
    if [[ -n "$cnpg_reason" ]]; then
      printf '{"_present": false, "_reason": "%s"}' "$(json_escape "$cnpg_reason")"
    else
      printf '%s\n' "$cnpg" | psv_to_json namespace name instances image storage_size storage_class requests_cpu requests_memory limits_cpu limits_memory
    fi
    printf ',\n"pods": '
    printf '%s\n' "$pods" | psv_to_json namespace name cluster node requests_cpu requests_memory limits_cpu limits_memory
    printf ',\n"pvcs": '
    printf '%s\n' "$pvcs" | psv_to_json namespace name cluster requested_storage capacity_storage storage_class
    printf '\n}\n'
  } > "$BUNDLE/inventory_$SCOPE.json"
  add_family inventory "inventory_$SCOPE.json" true

  # ---- usage: kubectl top (needs metrics-server) — a single instant, not a window ----
  local topn topp
  if topn="$(kube top nodes --no-headers 2>/dev/null)" && [[ -n "$topn" ]]; then
    topp="$(kube top pods "${nsflag[@]}" -l cnpg.io/cluster --containers --no-headers 2>/dev/null)" || topp=""
    {
      printf '{\n"_meta": {"family":"metrics","source":"kubectl top (metrics-server)","kind":"single instant, NOT a window average or p95","collected_at":"%s"},\n' "$NOW"
      printf '"top_nodes": '
      printf '%s\n' "$topn" | tr -s ' ' '|' | psv_to_json name cpu_cores cpu_percent memory_bytes memory_percent
      printf ',\n"top_pods": '
      printf '%s\n' "$topp" | tr -s ' ' '|' | psv_to_json pod container cpu_cores memory_bytes
      printf '\n}\n'
    } > "$BUNDLE/metrics_$SCOPE.json"
    add_family metrics "metrics_$SCOPE.json" true
  else
    write_absent "$BUNDLE/metrics_$SCOPE.json" metrics "metrics-server not available (kubectl top failed): no usage data, requests/limits only"
    add_family metrics "metrics_$SCOPE.json" false "metrics-server not available (kubectl top failed): no usage data, requests/limits only"
  fi
}

# =============================================================================
#  main
# =============================================================================
case "$PROVIDER" in
  aws)    collect_aws ;;
  manual) collect_manual ;;
  k8s)    collect_k8s ;;
esac

# ---- SHA256SUMS over every family file, then the manifest LAST (R3) ----
( cd "$BUNDLE" && for f in *.json; do printf '%s  %s\n' "$(sha256_of "$f")" "$f"; done > SHA256SUMS ) \
  || die "cannot write SHA256SUMS"

MANIFEST="$BUNDLE/manifest.json"
{
  printf '{\n'
  printf '  "blitzcost_version": "%s",\n' "$KIT_VERSION"
  printf '  "tier": "T4",\n'
  printf '  "provider": "%s",\n' "$PROVIDER"
  printf '  "provider_cli_version": "%s",\n' "$(json_escape "$CLI_VERSION")"
  printf '  "generated_at": "%s",\n' "$NOW"
  printf '  "host": "%s",\n' "$(json_escape "$HOST_LABEL")"
  printf '  "databases": ["%s"],\n' "$(json_escape "$SCOPE")"
  printf '  "window_days": %s,\n' "$([[ "$PROVIDER" == aws ]] && echo "$DAYS" || echo null)"
  printf '  "families": {\n'
  fam_first=1
  for fam in "${FAMILIES[@]}"; do
    IFS='|' read -r fname ffile fpresent freason <<< "$fam"
    (( fam_first )) || printf ',\n'
    fam_first=0
    if [[ -n "$freason" ]]; then
      printf '    "%s": {"file": "%s", "present": %s, "reason": "%s"}' "$fname" "$ffile" "$fpresent" "$(json_escape "$freason")"
    else
      printf '    "%s": {"file": "%s", "present": %s}' "$fname" "$ffile" "$fpresent"
    fi
  done
  printf '\n  },\n  "files": [\n'
  file_first=1
  for f in "$BUNDLE"/*.json "$BUNDLE"/SHA256SUMS; do
    [[ "$(basename "$f")" == manifest.json ]] && continue
    (( file_first )) || printf ',\n'
    file_first=0
    printf '    {"name": "%s", "size_bytes": %s}' "$(basename "$f")" "$(wc -c < "$f" | tr -d ' ')"
  done
  printf '\n  ]\n}\n'
} > "$MANIFEST"

info "bundle written: $BUNDLE"
info "verify with: bash <blitz-common>/lib/battle-test.sh $BUNDLE"
if (( WARNS > 0 )); then
  printf 'WARN  %s warning(s) above: this collection is NOT clean\n' "$WARNS" >&2
fi
exit 0
