#!/usr/bin/env bash
# =============================================================================
#  blitzcost-collect / tests/run-tests.sh — collector test suite (fixtures only).
#
#  Runs cost_collect.sh against the SYNTHETIC fixtures through the fake aws / kubectl
#  (tests/stubs) and proves, with the SHARED verifier blitz-common/lib/battle-test.sh:
#    1. each fixture collection exits 0, prints no WARN line, and the bundle PASSES;
#    2. the sentinel secret planted in the raw API responses never reaches a bundle (R1);
#    3. only read-only calls were issued (aws describe-*/get-*, kubectl get/top);
#    4. the verifier FAILS (exit 1, RESULT: FAILED) on corrupted bundles: truncated JSON,
#       empty family file, injected secret, missing manifest, byte-order mark (R5);
#    5. a failed collection leaves NO manifest.json (a killed collection, not an empty one);
#    6. declared-absent families (no metrics-server, no CNPG CRD, no EC2) are well formed;
#    7. usage errors exit 2; shellcheck -S error, bash -n and py_compile are clean.
#
#  Usage:  bash tests/run-tests.sh          (from the repo root; needs ../blitz-common)
#  Validation status of everything exercised here: `code + fixtures`, never `live`.
#  No file is deleted: work happens in a fresh mktemp directory left for the OS to clean.
# =============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMMON="${BLITZ_COMMON:-$ROOT/../blitz-common}"
VERIFIER="$COMMON/lib/battle-test.sh"
SENTINEL="BLITZ-SECRET-987654"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/blitzcost-collect-tests.XXXXXX")"
export PATH="$ROOT/tests/stubs/bin:$PATH"
export BLITZCOST_NOW="2026-12-19T12:00:00Z"

PASS=0; FAIL=0
ok()  { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }
check() {  # <description> <command...> : passes when the command succeeds
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}
section() { printf '\n== %s\n' "$1"; }

[[ -f "$VERIFIER" ]] || { echo "shared verifier not found: $VERIFIER"; exit 2; }
echo "work directory: $WORK"

# Run the collector; echo the bundle path; capture stdout/stderr and the exit code.
#   collect <label> <fixture-dir> <args...>
collect() {
  local label="$1" fixture="$2"; shift 2
  mkdir -p "$WORK/$label"
  BLITZCOST_FIXTURE_DIR="$fixture" BLITZCOST_STUB_LOG="$WORK/$label.calls" \
    bash "$ROOT/cost_collect.sh" "$@" --out "$WORK/$label" >"$WORK/$label.out" 2>"$WORK/$label.err"
  echo $? > "$WORK/$label.rc"
}
bundle_of() { ls -d "$WORK/$1"/blitzcost_audit_* 2>/dev/null | head -1; }
# Number of lines that are exactly WARN lines in a stream.
warn_lines() { grep -c '^WARN' "$1" 2>/dev/null || true; }

# --- 1. fixture collections -----------------------------------------------------------
section "1. collection of each SYNTHETIC fixture"
collect aws "$ROOT/tests/fixtures/aws-SYNTHETIC" --provider aws --region eu-west-3 --days 14 --with-ec2
collect aws-noec2 "$ROOT/tests/fixtures/aws-SYNTHETIC" --provider aws --region eu-west-3 --days 7
collect k8s "$ROOT/tests/fixtures/k8s-SYNTHETIC" --provider k8s
collect k8sbare "$ROOT/tests/fixtures/k8s-SYNTHETIC-nometrics" --provider k8s
mkdir -p "$WORK/manual"
BLITZCOST_FIXTURE_DIR="" bash "$ROOT/cost_collect.sh" --provider manual \
  --inventory "$ROOT/tests/fixtures/manual-SYNTHETIC/synthetic-vms.csv" --out "$WORK/manual" \
  >"$WORK/manual.out" 2>"$WORK/manual.err"; echo $? > "$WORK/manual.rc"

for label in aws aws-noec2 k8s k8sbare manual; do
  [[ "$(cat "$WORK/$label.rc")" == "0" ]] && ok "$label: exit 0" || bad "$label: exit $(cat "$WORK/$label.rc")"
  [[ "$(warn_lines "$WORK/$label.err")" == "0" && "$(warn_lines "$WORK/$label.out")" == "0" ]] \
    && ok "$label: no WARN line" || bad "$label: WARN line(s) present"
  b="$(bundle_of "$label")"
  if out="$(bash "$VERIFIER" "$b" --password "$SENTINEL" 2>&1)" && grep -q 'RESULT: PASSED' <<< "$out"; then
    ok "$label: battle-test RESULT: PASSED ($(grep -E 'passed, ' <<< "$out" | tr -s ' '))"
  else
    bad "$label: battle-test did not pass"; printf '%s\n' "$out" | grep -E 'FAIL' | head -5
  fi
done

# --- 2. zero-knowledge ---------------------------------------------------------------
section "2. zero-knowledge (R1): sentinel and forbidden fields never reach a bundle"
for label in aws aws-noec2; do
  n="$(grep -rl "$SENTINEL" "$(bundle_of "$label")" 2>/dev/null | wc -l | tr -d ' ')"
  [[ "$n" == "0" ]] && ok "$label: sentinel $SENTINEL absent from every bundle file" || bad "$label: sentinel found in $n file(s)"
  n="$(grep -rEl 'MasterUsername|TagList|"Tags"|KmsKeyId|Endpoint|PrivateIpAddress|KeyName' "$(bundle_of "$label")" 2>/dev/null | wc -l | tr -d ' ')"
  [[ "$n" == "0" ]] && ok "$label: no tags/endpoint/username/KMS/IP field name in the bundle" || bad "$label: forbidden field names in $n file(s)"
done
# the fake kubectl refuses any call naming env/secret/configmap...: prove it refuses, so that a
# collector that asked for them would fail the K8s collection above
if BLITZCOST_FIXTURE_DIR="$ROOT/tests/fixtures/k8s-SYNTHETIC" kubectl get secrets -o json >/dev/null 2>&1; then
  bad "stub kubectl served 'get secrets' (the R1 guard is broken)"
else ok "stub kubectl refuses 'get secrets' (guard works, so the K8s run proves nothing sensitive is requested)"; fi
if grep -Eiq 'secret|configmap|(^| )env|annotations|volumes' "$WORK/k8s.calls"; then
  bad "collector issued a kubectl call naming a forbidden resource"; else ok "k8s: no kubectl call names env/secret/configmap/annotations/volumes"; fi

# --- 3. read-only ---------------------------------------------------------------------
section "3. read-only: only describe-* / get-* / top calls"
if grep -Ev -- '(describe-db-instances|describe-db-clusters|describe-instances|describe-volumes|describe-security-groups|get-metric-statistics|^--version)' "$WORK/aws.calls" | grep -q .; then
  bad "aws: a non read-only or unexpected call was issued"; else ok "aws: $(wc -l < "$WORK/aws.calls" | tr -d ' ') calls, all read-only"; fi
if grep -Ev '^(get |top |version|config current-context)' "$WORK/k8s.calls" | grep -q .; then
  bad "kubectl: a non read-only call was issued"; else ok "kubectl: $(wc -l < "$WORK/k8s.calls" | tr -d ' ') calls, all get/top/version/config-current-context"; fi
check "aws: describe-instances/describe-volumes NOT called without --with-ec2" \
  bash -c "! grep -Eq 'ec2 describe-(instances|volumes)' '$WORK/aws-noec2.calls'"
check "aws: os_security.json is a measured managed family (self declared absent)" \
  python3 -c 'import json,sys,glob; d=json.load(open(glob.glob(sys.argv[1]+"/os_security.json")[0])); sys.exit(0 if d["managed"].get("_present") is True and d["self"].get("_present") is False else 1)' "$(bundle_of aws)"
check "aws: a vulnerable fixture instance is measured (publicly_accessible + world cidr reach the bundle)" \
  bash -c "grep -q '\\\"publicly_accessible\\\": true' '$(bundle_of aws)/os_security.json' && grep -q '0.0.0.0/0' '$(bundle_of aws)/os_security.json'"

# --- 4. the verifier must FAIL on corrupted bundles ---------------------------------------
section "4. the shared verifier FAILS on corrupted bundles (R5)"
GOOD="$(bundle_of aws)"
# corrupt <name> <python-statements operating on dir d>
corrupt() {
  local name="$1" code="$2"
  cp -r "$GOOD" "$WORK/corrupt-$name"
  python3 - "$WORK/corrupt-$name" <<PY
import json, os, sys
d = sys.argv[1]
def resize_manifest():
    m = json.load(open(os.path.join(d, "manifest.json")))
    for f in m["files"]:
        f["size_bytes"] = os.path.getsize(os.path.join(d, f["name"]))
    json.dump(m, open(os.path.join(d, "manifest.json"), "w"), indent=1)
$code
PY
}
expect_fail() {  # <name> <expected FAIL fragment> [verifier extra args...]
  local name="$1" frag="$2"; shift 2
  local out rc
  out="$(bash "$VERIFIER" "$WORK/corrupt-$name" "$@" 2>&1)"; rc=$?
  if [[ $rc -eq 1 ]] && grep -q 'RESULT: FAILED' <<< "$out" && grep -q "$frag" <<< "$out"; then
    ok "corrupted '$name' -> exit 1, RESULT: FAILED, reports: $frag"
  else bad "corrupted '$name' was NOT rejected as expected (rc=$rc, wanted: $frag)"; printf '%s\n' "$out" | tail -6; fi
}
corrupt truncated 'p = os.path.join(d, "metrics_aws-eu-west-3.json"); t = open(p).read(); open(p, "w").write(t[: len(t) // 2]); resize_manifest()'
expect_fail truncated 'metrics_aws-eu-west-3.json does not parse'
corrupt emptyfamily 'open(os.path.join(d, "inventory_aws-eu-west-3.json"), "w").write(""); resize_manifest()'
expect_fail emptyfamily 'inventory_aws-eu-west-3.json is suspiciously small'
corrupt secret 'p = os.path.join(d, "inventory_aws-eu-west-3.json"); j = json.load(open(p)); j["rds_instances"][0]["MasterUserPassword"] = "'"$SENTINEL"'"; json.dump(j, open(p, "w"), indent=1); resize_manifest()'
expect_fail secret 'a secret (password hash / credential block) is present' --password "$SENTINEL"
expect_fail secret 'the password appears in' --password "$SENTINEL"
corrupt tags 'p = os.path.join(d, "inventory_aws-eu-west-3.json"); j = json.load(open(p)); j["rds_instances"][0]["TagList"] = [{"Key": "k", "Value": "v"}]; json.dump(j, open(p, "w"), indent=1); resize_manifest()'
expect_fail tags 'a secret (password hash / credential block) is present'
corrupt awskey 'p = os.path.join(d, "inventory_aws-eu-west-3.json"); j = json.load(open(p)); j["_meta"]["oops"] = "AKIA" + "ABCDEFGHIJKLMNOP"; json.dump(j, open(p, "w"), indent=1); resize_manifest()'
expect_fail awskey 'a secret (password hash / credential block) is present'
corrupt nomanifest 'os.rename(os.path.join(d, "manifest.json"), os.path.join(d, "manifest.json.moved"))'
expect_fail nomanifest 'manifest.json is missing'
corrupt bom 'p = os.path.join(d, "manifest.json"); b = open(p, "rb").read(); open(p, "wb").write(b"\xef\xbb\xbf" + b)'
expect_fail bom 'manifest.json starts with a byte-order mark'
corrupt cliError 'p = os.path.join(d, "metrics_aws-eu-west-3.json"); open(p, "w").write("An error occurred (AccessDenied) when calling the GetMetricStatistics operation"); resize_manifest()'
expect_fail cliError 'contains an error message, not JSON'
corrupt sizelie 'p = os.path.join(d, "metrics_aws-eu-west-3.json"); open(p, "a").write("\n")'
expect_fail sizelie 'size mismatch for metrics_aws-eu-west-3.json'

# --- 5. a failed collection writes no manifest ---------------------------------------------
section "5. failed collection = no manifest.json (killed, not empty)"
mkdir -p "$WORK/fail"
BLITZCOST_FIXTURE_DIR="$WORK/does-not-exist" bash "$ROOT/cost_collect.sh" --provider aws --region eu-west-3 --out "$WORK/fail" \
  >"$WORK/fail.out" 2>"$WORK/fail.err"; rc=$?
[[ $rc -eq 1 ]] && ok "aws call failure -> exit 1" || bad "aws call failure -> exit $rc (wanted 1)"
grep -q '^ERROR' "$WORK/fail.err" && ok "failure is reported as an ERROR line" || bad "no ERROR line on failure"
b="$(bundle_of fail)"
[[ -n "$b" && ! -e "$b/manifest.json" ]] && ok "no manifest.json in the partial bundle" || bad "manifest.json exists after a failed collection"
out="$(bash "$VERIFIER" "$b" 2>&1)"; rc=$?
[[ $rc -eq 1 ]] && grep -q 'manifest.json is missing' <<< "$out" && ok "the verifier rejects the partial bundle" || bad "the verifier accepted a partial bundle"

# --- 6. declared-absent families --------------------------------------------------------------
section "6. declared-absent families"
for pair in "k8sbare:metrics_k8s-synthetic-k8s-bare.json:metrics-server" "aws-noec2:ec2_instances.json:not requested" "manual:metrics_manual-synthetic-vms.json:declared"; do
  IFS=: read -r label file reason <<< "$pair"
  f="$(bundle_of "$label")/$file"
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("_present") is False and sys.argv[2] in d.get("_reason","") else 1)' "$f" "$reason"; then
    ok "$label: $file declares _present:false with a reason (…$reason…)"
  else bad "$label: $file is not a well-formed declared-absent family"; fi
done
check "k8sbare: no CloudNativePG CRD is declared in inventory" \
  python3 -c 'import json,sys,glob; d=json.load(open(glob.glob(sys.argv[1]+"/inventory_*.json")[0])); sys.exit(0 if d["cnpg_clusters"].get("_present") is False else 1)' "$(bundle_of k8sbare)"
check "manifest.families mirrors presence (aws-noec2: ec2_instances present=false)" \
  python3 -c 'import json,sys; m=json.load(open(sys.argv[1]+"/manifest.json")); sys.exit(0 if m["families"]["ec2_instances"]["present"] is False and m["tier"]=="T4" and m["families"]["metrics"]["present"] is True else 1)' "$(bundle_of aws-noec2)"

# --- 7. usage errors and static checks ---------------------------------------------------------
section "7. usage errors + static checks"
for args in "--provider" "--provider aws --out $WORK/u" "--provider aws --region eu-west-3 --days 0 --out $WORK/u" "--provider aws --region eu-west-3 --days 61 --out $WORK/u" "--provider nope --out $WORK/u" "--provider manual --out $WORK/u"; do
  # shellcheck disable=SC2086
  bash "$ROOT/cost_collect.sh" $args >/dev/null 2>&1; rc=$?
  [[ $rc -eq 2 ]] && ok "usage error exits 2: $args" || bad "usage error exit $rc (wanted 2): $args"
done
mapfile -t SHELLS < <(find "$ROOT" -name '*.sh' -not -path '*/.git/*'; ls "$ROOT"/tests/stubs/bin/*)
for f in "${SHELLS[@]}"; do
  bash -n "$f" && ok "bash -n $(basename "$f")" || bad "bash -n $f"
  if command -v shellcheck >/dev/null 2>&1; then shellcheck -S error "$f" && ok "shellcheck -S error $(basename "$f")" || bad "shellcheck $f"; fi
done
for f in "$ROOT"/tests/stubs/*.py "$ROOT"/tests/fixtures/gen_fixtures.py; do
  python3 -c 'import py_compile,sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)' "$f" "$WORK/compiled.pyc" \
    && ok "py_compile $(basename "$f")" || bad "py_compile $f"
done

printf '\n== SUMMARY: %d passed, %d failed (work dir: %s)\n' "$PASS" "$FAIL" "$WORK"
if (( FAIL > 0 )); then echo "RESULT: FAILED"; exit 1; fi
echo "RESULT: PASSED"
exit 0
