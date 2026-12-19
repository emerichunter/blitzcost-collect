#!/usr/bin/env python3
# =============================================================================
#  blitzcost-collect / tests/stubs/stub_kubectl.py — FAKE `kubectl` for fixture tests.
#
#  TEST SCAFFOLDING (status `code + fixtures`, never `live`). It does NOT evaluate
#  jsonpath: it returns the '|'-separated rows that the collector's whitelisted
#  jsonpath is *expected* to produce, stored in $BLITZCOST_FIXTURE_DIR:
#      nodes.psv  cnpg.psv  pods.psv  pvcs.psv  top_nodes.txt  top_pods.txt  context
#  A missing cnpg.psv simulates a cluster without the CloudNativePG CRD; a missing
#  top_nodes.txt simulates a cluster without metrics-server.
#
#  What it DOES enforce (Iron Rule R1, read-only):
#    * any argument naming env / envFrom / secret / configmap / annotations / volumes /
#      data / stringData makes the call fail: the collector must never ask for them;
#    * only get / top / version / config current-context are served (no apply, delete, ...).
#  Every call is appended to $BLITZCOST_STUB_LOG when set.
# =============================================================================
import os
import re
import sys

FORBIDDEN = re.compile(r"(?<![A-Za-z])(env|envFrom|secrets?|configmaps?|annotations|volumes|stringData|data)(?![A-Za-z])")


def main():
    args = sys.argv[1:]
    log = os.environ.get("BLITZCOST_STUB_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\n")
    fixture = os.environ.get("BLITZCOST_FIXTURE_DIR", "")
    clean, i = [], 0
    while i < len(args):
        if args[i] in ("--context", "--namespace", "-n"):
            i += 2
        elif args[i] in ("--all-namespaces", "-A"):
            i += 1
        else:
            clean.append(args[i]); i += 1
    if not clean:
        return 1
    verb = clean[0]
    for a in args:
        if FORBIDDEN.search(a):
            print("stub-kubectl: refusing a call that names a forbidden field: %r" % a, file=sys.stderr)
            return 1

    def emit(name, missing_msg):
        path = os.path.join(fixture, name)
        if not os.path.isfile(path):
            print(missing_msg, file=sys.stderr)
            return 1
        with open(path, encoding="utf-8") as fh:
            sys.stdout.write(fh.read())
        return 0

    if verb == "version":
        print("Client Version: v1.99.0-FIXTURE-STUB")
        return 0
    if verb == "config" and clean[1:2] == ["current-context"]:
        return emit("context", "error: current-context is not set")
    if verb == "get":
        res = clean[1]
        if res == "crd":
            return 0 if os.path.isfile(os.path.join(fixture, "cnpg.psv")) else 1
        if res == "nodes":
            return emit("nodes.psv", "error: no nodes fixture")
        if res.startswith("clusters.postgresql.cnpg.io"):
            return emit("cnpg.psv", "error: the server doesn't have a resource type \"clusters\"")
        if res == "pods":
            return emit("pods.psv", "error: no pods fixture")
        if res == "pvc":
            return emit("pvcs.psv", "error: no pvc fixture")
    if verb == "top" and clean[1:2] == ["nodes"]:
        return emit("top_nodes.txt", "error: Metrics API not available")
    if verb == "top" and clean[1:2] == ["pods"]:
        return emit("top_pods.txt", "error: Metrics API not available")
    print("stub-kubectl: unsupported or non read-only call: %s" % " ".join(args), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
