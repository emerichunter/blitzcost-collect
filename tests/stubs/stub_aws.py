#!/usr/bin/env python3
# =============================================================================
#  blitzcost-collect / tests/stubs/stub_aws.py — FAKE `aws` CLI for fixture tests.
#
#  This is TEST SCAFFOLDING, not a collector component (the collector itself needs
#  no Python). It replays canned API responses so that cost_collect.sh can be run
#  with no AWS account. Validation status of everything it enables: `code + fixtures`,
#  NEVER `live` (see docs/VALIDATION.md).
#
#  Behaviour
#    * Fixture directory: $BLITZCOST_FIXTURE_DIR, containing
#        rds_describe_db_instances.json, rds_describe_db_clusters.json,
#        ec2_describe_instances.json, ec2_describe_volumes.json,
#        ec2_describe_security_groups.json   (RAW API responses, shape copied from the
#        official API references, WITH the fields a real response carries and the
#        collector must NOT keep: tags, usernames, endpoints)
#        cloudwatch.spec.json   (series generators, see below)
#    * Only read-only operations (describe-*, get-*) are served; anything else exits 255.
#    * `--query` is evaluated with a small JMESPath subset (field access, [] projection,
#      [n] index, [?filter], multiselect hash, ==, avg/min/max/sum/length/starts_with,
#      backtick JSON literals): exactly what cost_collect.sh uses. A query outside the
#      subset fails loudly rather than silently returning something.
#    * Every call is appended to $BLITZCOST_STUB_LOG (if set) for the "read-only only" proof.
#
#  CloudWatch series generator (cloudwatch.spec.json)
#    key  "<Namespace>|<MetricName>|<DimensionName>=<DimensionValue>"
#    value {"base": b, "amp": a, "spread": s, "peak": p, "p95_delta": d, "sum_per_hour": h}
#    hour i (0-based) of the requested window:
#      tri(i)  = ((i % 24) - 11.5) / 11.5            (daily triangle, mean 0 over full days)
#      Average = base + amp * tri(i)
#      Minimum = max(0, Average - spread)
#      Maximum = Average + spread (+ peak at hour 100: one deterministic spike)
#      p95     = Average + p95_delta
#      Sum     = sum_per_hour * (1 + 0.2 * tri(i))
#    A series absent from the spec yields an empty Datapoints array (like CloudWatch).
#
#  API shapes copied from (read 2026-12-19):
#    https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html
#    https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
#    https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricStatistics.html
#    https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_Datapoint.html
#    https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Volume.html
#    https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Instance.html
# =============================================================================
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

# ----------------------------------------------------------------------------
# Mini JMESPath (subset)
# ----------------------------------------------------------------------------
TOKEN = re.compile(r"\s*(==|`(?:[^`\\]|\\.)*`|[A-Za-z_][A-Za-z0-9_]*|-?\d+|[.\[\]{}(),:?@*])")


def tokenize(text):
    pos, out = 0, []
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m:
            if text[pos:].strip() == "":
                break
            raise SystemExit("stub-aws: unsupported query syntax near %r" % text[pos:pos + 20])
        out.append(m.group(1))
        pos = m.end()
    return out


class P:  # recursive-descent parser -> closures
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, expect=None):
        tok = self.peek()
        if expect is not None and tok != expect:
            raise SystemExit("stub-aws: expected %r got %r" % (expect, tok))
        self.i += 1
        return tok

    def expr(self):
        left = self.chain()
        if self.peek() == "==":
            self.take()
            right = self.chain()
            return lambda d, l=left, r=right: l(d) == r(d)
        return left

    def chain(self):
        steps = [self.primary()]
        while self.peek() in (".", "["):
            tok = self.take()
            if tok == ".":
                if self.peek() == "{":
                    steps.append(("map", self.hash_())); continue
                steps.append(("field", self.take()))
            else:  # '['
                nxt = self.peek()
                if nxt == "]":
                    self.take(); steps.append(("flatten", None))
                elif nxt == "?":
                    self.take(); cond = self.expr(); self.take("]"); steps.append(("filter", cond))
                else:
                    n = int(self.take()); self.take("]"); steps.append(("index", n))
        head = steps[0]

        def run(data):
            val, proj = head(data), False
            for kind, arg in steps[1:]:
                if kind == "flatten":
                    flat = []
                    for x in (val or []):
                        flat.extend(x if isinstance(x, list) else [x])
                    val, proj = flat, True
                elif kind == "filter":
                    val, proj = [x for x in (val or []) if arg(x)], True
                elif kind == "index":
                    val = val[arg] if isinstance(val, list) and -len(val) <= arg < len(val) else None
                elif proj:
                    if kind == "field":
                        val = [x.get(arg) for x in val if isinstance(x, dict) and x.get(arg) is not None]
                    else:  # map hash over projection
                        val = [arg(x) for x in val]
                else:
                    val = val.get(arg) if (kind == "field" and isinstance(val, dict)) else (arg(val) if kind == "map" else None)
            return val
        return run

    def primary(self):
        tok = self.peek()
        if tok == "{":
            return self.hash_()
        if tok and tok.startswith("`"):
            self.take()
            raw = tok[1:-1]
            try:
                value = json.loads(raw)
            except ValueError:
                value = raw
            return lambda d, v=value: v
        if tok == "@":
            self.take(); return lambda d: d
        name = self.take()
        if self.peek() == "(":
            self.take("(")
            args = []
            while self.peek() != ")":
                args.append(self.expr())
                if self.peek() == ",":
                    self.take()
            self.take(")")
            return lambda d, n=name, a=args: FUNCS[n](*[x(d) for x in a])
        return lambda d, n=name: d.get(n) if isinstance(d, dict) else None

    def hash_(self):
        self.take("{")
        pairs = []
        while self.peek() != "}":
            key = self.take(); self.take(":"); pairs.append((key, self.expr()))
            if self.peek() == ",":
                self.take()
        self.take("}")
        return lambda d: {k: e(d) for k, e in pairs}


def _nums(x):
    return [v for v in (x or []) if v is not None]


FUNCS = {
    "avg": lambda x: (sum(_nums(x)) / len(_nums(x))) if _nums(x) else None,
    "min": lambda x: min(_nums(x)) if _nums(x) else None,
    "max": lambda x: max(_nums(x)) if _nums(x) else None,
    "sum": lambda x: sum(_nums(x)),
    "length": lambda x: len(x) if x is not None else 0,
    "starts_with": lambda s, p: isinstance(s, str) and s.startswith(p),
}


def evaluate(query, data):
    p = P(tokenize(query))
    val = p.expr()(data)
    if p.peek() is not None:
        raise SystemExit("stub-aws: trailing tokens in query: %r" % p.t[p.i:])
    return val


# ----------------------------------------------------------------------------
# Fake CLI
# ----------------------------------------------------------------------------
def option(args, name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
    return None


def multi_option(args, name):
    """Values following --name up to the next --flag (e.g. --statistics A B C)."""
    out = []
    for i, a in enumerate(args):
        if a == name:
            for v in args[i + 1:]:
                if v.startswith("--"):
                    break
                out.append(v)
    return out


def parse_time(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def datapoints(spec, start, end, extended):
    n = max(1, int(round((end - start).total_seconds() / 3600.0)))
    points = []
    for i in range(n):
        tri = ((i % 24) - 11.5) / 11.5
        avg = spec.get("base", 0) + spec.get("amp", 0) * tri
        ts = (start + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        pt = {"Timestamp": ts, "Unit": spec.get("unit", "None")}
        if "sum_per_hour" in spec:
            pt["Sum"] = round(spec["sum_per_hour"] * (1 + 0.2 * tri), 3)
        elif extended:
            pt["ExtendedStatistics"] = {extended: round(avg + spec.get("p95_delta", 0), 6)}
        else:
            spread = spec.get("spread", 0)
            pt["Average"] = round(avg, 6)
            pt["Minimum"] = round(max(0, avg - spread), 6)
            pt["Maximum"] = round(avg + spread + (spec.get("peak", 0) if i == 100 else 0), 6)
        points.append(pt)
    return points


def main():
    args = sys.argv[1:]
    log = os.environ.get("BLITZCOST_STUB_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\n")
    if args and args[0] == "--version":
        print("aws-cli/2.99.0-FIXTURE-STUB Python/3 Linux/x86_64 (NOT A REAL AWS CLI)")
        return 0
    # strip global options
    clean, i = [], 0
    while i < len(args):
        if args[i] in ("--region", "--profile", "--output", "--endpoint-url"):
            i += 2
        elif args[i] == "--no-cli-pager":
            i += 1
        else:
            clean.append(args[i]); i += 1
    fixture = os.environ.get("BLITZCOST_FIXTURE_DIR")
    if not fixture:
        print("stub-aws: BLITZCOST_FIXTURE_DIR not set", file=sys.stderr)
        return 255
    service, operation = clean[0], clean[1]
    output = option(args, "--output") or "json"
    query = option(clean, "--query")
    if service == "ce" and operation == "get-cost-and-usage":
        pass  # allow Cost Explorer (read-only)
    elif not (operation.startswith("describe-") or operation.startswith("get-")):
        print("\nAn error occurred (AccessDenied) when calling the %s operation: stub refuses non read-only calls" % operation, file=sys.stderr)
        return 255

    def load(name):
        with open(os.path.join(fixture, name), encoding="utf-8") as fh:
            return json.load(fh)

    if (service, operation) == ("rds", "describe-db-instances"):
        data = load("rds_describe_db_instances.json")
    elif (service, operation) == ("rds", "describe-db-clusters"):
        data = load("rds_describe_db_clusters.json")
    elif (service, operation) == ("ec2", "describe-instances"):
        data = load("ec2_describe_instances.json")
    elif (service, operation) == ("ec2", "describe-volumes"):
        data = load("ec2_describe_volumes.json")
    elif (service, operation) == ("ec2", "describe-security-groups"):
        data = load("ec2_describe_security_groups.json")
    elif (service, operation) == ("cloudwatch", "get-metric-statistics"):
        spec_all = load("cloudwatch.spec.json")
        ns, metric = option(clean, "--namespace"), option(clean, "--metric-name")
        dim = multi_option(clean, "--dimensions")[0]
        m = re.match(r"Name=([^,]+),Value=(.+)$", dim)
        key = "%s|%s|%s=%s" % (ns, metric, m.group(1), m.group(2))
        ext = (multi_option(clean, "--extended-statistics") or [None])[0]
        spec = spec_all.get(key)
        start, end = parse_time(option(clean, "--start-time")), parse_time(option(clean, "--end-time"))
        data = {"Label": metric, "Datapoints": datapoints(spec, start, end, ext) if spec else []}
    elif (service, operation) == ("ce", "get-cost-and-usage"):
        data = load("ce-get-cost-and-usage.json")
    else:
        print("\nAn error occurred (UnrecognizedClientException) when calling %s %s: stub has no fixture" % (service, operation), file=sys.stderr)
        return 255

    result = evaluate(query, data) if query else data
    if output == "text":
        if isinstance(result, list):
            print("\t".join(str(x) for x in result))
        elif result is not None:
            print(result)
    else:
        print(json.dumps(result, indent=4))
    return 0


if __name__ == "__main__":
    sys.exit(main())
