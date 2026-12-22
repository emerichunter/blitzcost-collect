#!/usr/bin/env python3
# =============================================================================
#  blitzcost-collect / collect_bill.py — F1: ingestion facture AWS (CUR / Cost Explorer)
#
#  Collecter les coûts RDS/Aurora RÉELS depuis la facture AWS. Deux modes :
#    aws    — AWS CLI `ce get-cost-and-usage` (read-only, gratuit, pas de boto3)
#    manual — CUR CSV local déposé par l'utilisateur
#
#  Zero-knowledge : UNIQUEMENT les line items RDS/Aurora. Jamais EC2, S3, Lambda,
#  transfert, etc. Pas de PII — line items = agrégats produit.
#  Sortie : output/rds_bill.json
#
#  Usage
#    python3 collect_bill.py --mode aws [--profile P] [--period 2026-11] --out DIR
#    python3 collect_bill.py --mode manual --cur FILE.csv --out DIR
#
#  Options
#    --mode aws|manual        mode d'entrée (obligatoire)
#    --profile P              AWS CLI profile (aws)
#    --period YYYY-MM         mois cible, défaut = mois précédent (aws) ou extrait du CUR (manual)
#    --cur FILE               chemin du CUR CSV (manual, obligatoire)
#    --out DIR                répertoire de sortie (obligatoire)
#    -h, --help               ce message
#
#  Test hooks: BLITZCOST_NOW, BLITZCOST_FIXTURE_DIR, BLITZCOST_STUB_LOG (see tests/stubs)
# =============================================================================
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone, timedelta

KIT_VERSION = "1.0"
RDS_PRODUCT_CODES = {"AmazonRDS", "AmazonAurora"}
RDS_USAGE_PREFIXES = ("RDS:", "Aurora:")
EXTENDED_SUPPORT_USAGE = "RDS:ExtendedSupport"


def die(msg):
    print(f"ERROR {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def utc_now():
    hook = os.environ.get("BLITZCOST_NOW")
    if hook:
        return hook
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_period_from_cur(cur_path):
    with open(cur_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            bill = row.get("bill/BillingPeriodStartDate", "")
            if bill:
                dt = datetime.strptime(bill[:7], "%Y-%m")
                return dt.strftime("%Y-%m")
    return ""


def parse_cur_row(row):
    region = (row.get("lineItem/RegionCode") or row.get("product/RegionCode") or "").strip()
    instance_class = (row.get("product/instanceType") or "").strip()
    engine = (row.get("product/engine") or row.get("product/databaseEngine") or "").strip()
    usage_type = (row.get("lineItem/UsageType") or "").strip()
    quantity = float(row.get("lineItem/UsageAmount", "0") or "0")
    cost = float(row.get("lineItem/UnblendedCost", "0") or "0")
    hours = quantity
    reservation_arn = (row.get("lineItem/ReservationArn") or "").strip()
    savings_plan_arn = (row.get("lineItem/SavingsPlanArn") or row.get("savingsPlan/SavingsPlanArn") or "").strip()
    discounted = bool(reservation_arn or savings_plan_arn)
    ri_or_sp = discounted
    return {
        "region": region,
        "instance_class": instance_class,
        "engine": engine,
        "usage_type": usage_type,
        "hours": hours,
        "quantity": quantity,
        "unblended_cost_usd": cost,
        "discounted": discounted,
        "ri_or_sp": ri_or_sp,
    }


def aggregate_lines(lines):
    groups = {}
    for line in lines:
        key = (line["region"], line["instance_class"], line["engine"], line["usage_type"])
        if key in groups:
            g = groups[key]
            g["hours"] += line["hours"]
            g["quantity"] += line["quantity"]
            g["unblended_cost_usd"] += line["unblended_cost_usd"]
            g["discounted"] = g["discounted"] or line["discounted"]
            g["ri_or_sp"] = g["ri_or_sp"] or line["ri_or_sp"]
        else:
            groups[key] = dict(line)
    return groups


def run_aws_cli(args_list):
    log = os.environ.get("BLITZCOST_STUB_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(" ".join(args_list) + "\n")
    env = os.environ.copy()
    return subprocess.run(
        args_list,
        capture_output=True, text=True, env=env,
    )


def collect_aws(profile, period):
    if not period:
        now = datetime.now(timezone.utc)
        first_of_month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        prev = first_of_month - timedelta(days=1)
        period = prev.strftime("%Y-%m")
    start = f"{period}-01"
    end_date = datetime.strptime(start, "%Y-%m-%d")
    if end_date.month == 12:
        end = f"{end_date.year + 1}-01-01"
    else:
        end = f"{end_date.year}-{end_date.month + 1:02d}-01"

    cmd = ["aws", "ce", "get-cost-and-usage",
           "--time-period", f"Start={start},End={end}",
           "--granularity", "MONTHLY",
           "--metrics", "UnblendedCost", "UsageQuantity",
           "--group-by", "Type=DIMENSION,Key=SERVICE",
           "Type=DIMENSION,Key=REGION",
           "Type=DIMENSION,Key=USAGE_TYPE",
           "Type=DIMENSION,Key=INSTANCE_TYPE",
           "--filter", '{"Dimensions":{"Key":"SERVICE","Values":["Amazon Relational Database Service","Amazon Aurora"]}}',
           "--output", "json",
           "--no-cli-pager"]
    if profile:
        cmd.extend(["--profile", profile])

    result = run_aws_cli(cmd)
    if result.returncode != 0:
        stderr = result.stderr.strip()
        if stderr:
            die(f"AWS CLI call failed: {stderr}")
        die(f"AWS CLI call failed (exit {result.returncode})")

    try:
        resp = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        die(f"AWS CLI returned invalid JSON: {e}")

    lines = []
    for group in resp.get("ResultsByTime", []):
        for grp in group.get("Groups", []):
            keys = grp.get("Keys", [])
            svc = keys[0] if len(keys) > 0 else ""
            region = keys[1] if len(keys) > 1 else ""
            usage_type = keys[2] if len(keys) > 2 else ""
            instance_type = keys[3] if len(keys) > 3 else ""
            if not usage_type.startswith(RDS_USAGE_PREFIXES):
                continue
            if not svc:
                continue
            metrics = grp.get("Metrics", {})
            uc = metrics.get("UnblendedCost", {}).get("Amount", "0")
            uq = metrics.get("UsageQuantity", {}).get("Amount", "0")
            engine_label = "postgresql"
            if "aurora" in svc.lower():
                engine_label = "aurora-postgresql"
            lines.append({
                "region": region,
                "instance_class": instance_type,
                "engine": engine_label,
                "usage_type": usage_type,
                "hours": float(uq),
                "quantity": float(uq),
                "unblended_cost_usd": float(uc),
                "discounted": False,
                "ri_or_sp": False,
            })
    return lines, period


def collect_manual(cur_path, period):
    if not os.path.isfile(cur_path):
        die(f"CUR file not found: {cur_path}")
    if not period:
        period = detect_period_from_cur(cur_path)
    if not period:
        period = "unknown"
    lines = []
    with open(cur_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            prod_code = (row.get("lineItem/ProductCode") or "").strip()
            usage_type = (row.get("lineItem/UsageType") or "").strip()
            if prod_code not in RDS_PRODUCT_CODES:
                continue
            if not usage_type.startswith(RDS_USAGE_PREFIXES):
                continue
            lines.append(parse_cur_row(row))
    return lines, period


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        doc = __doc__ or ""
        idx = doc.find("Test hooks")
        print(doc[:idx] if idx > 0 else doc, file=sys.stderr)
        sys.exit(2)

    mode = ""
    profile = ""
    period = ""
    cur_path = ""
    out_dir = ""

    i = 0
    while i < len(args):
        if args[i] == "--mode":
            i += 1
            mode = args[i] if i < len(args) else ""
        elif args[i] == "--profile":
            i += 1
            profile = args[i] if i < len(args) else ""
        elif args[i] == "--period":
            i += 1
            period = args[i] if i < len(args) else ""
        elif args[i] == "--cur":
            i += 1
            cur_path = args[i] if i < len(args) else ""
        elif args[i] == "--out":
            i += 1
            out_dir = args[i] if i < len(args) else ""
        else:
            die(f"unknown option: {args[i]}")
        i += 1

    if not mode or mode not in ("aws", "manual"):
        die("--mode is required (aws|manual)")
    if not out_dir:
        die("--out is required")
    if mode == "manual" and not cur_path:
        die("--cur FILE is required for --mode manual")

    now = utc_now()
    os.makedirs(out_dir, exist_ok=True)

    if mode == "aws":
        lines, period = collect_aws(profile, period)
    else:
        lines, period = collect_manual(cur_path, period)

    groups = aggregate_lines(lines)

    extended_support_lines = [g for g in groups.values() if g["usage_type"] == EXTENDED_SUPPORT_USAGE]
    es_cost = sum(g["unblended_cost_usd"] for g in extended_support_lines)
    es_present = len(extended_support_lines) > 0

    rds_lines = sorted(groups.values(), key=lambda x: (x["region"], x["instance_class"], x["usage_type"]))
    rds_total = sum(g["unblended_cost_usd"] for g in rds_lines)

    sha_input = ""
    if mode == "manual" and cur_path:
        sha_input = sha256_of(cur_path)

    output = {
        "_meta": {
            "mode": mode,
            "period": period,
            "generated": now,
            "sha256_input": sha_input,
        },
        "rds_lines": rds_lines,
        "extended_support": {
            "present": es_present,
            "cost_usd": round(es_cost, 2),
            "version": "13",
        },
        "rds_total_usd": round(rds_total, 2),
    }

    out_file = os.path.join(out_dir, "rds_bill.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"INFO  rds_bill written: {out_file}")
    if es_present:
        print(f"INFO  Extended Support detected: ${es_cost:.2f}")
    else:
        print("INFO  Extended Support: not present")
    print(f"INFO  RDS total (unblended): ${rds_total:.2f}")

    if not lines and mode == "aws":
        print("INFO  No RDS line items found for this period.")

    return 0


if __name__ == "__main__":
    sys.exit(main())