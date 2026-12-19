#!/usr/bin/env python3
# =============================================================================
#  blitzcost-collect / tests/fixtures/gen_fixtures.py
#
#  Generates the SYNTHETIC fixture directories replayed by the fake aws / kubectl
#  (tests/stubs). Nothing here is client data: every name carries "synthetic".
#  Output is deterministic; the generated files are committed so reviewers can read
#  them without running this script.
#
#  Raw API responses reproduce the SHAPE documented by AWS (see stub_aws.py header),
#  deliberately INCLUDING fields the collector must never keep (tags, usernames,
#  endpoints, KMS keys): a sentinel secret proves they are filtered out.
#
#  Usage: python3 tests/fixtures/gen_fixtures.py   (run from the repo root)
# =============================================================================
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SENTINEL = "BLITZ-SECRET-987654"
GIB = 1024 ** 3


def write(directory, name, obj):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, name), "w", encoding="utf-8") as fh:
        if isinstance(obj, str):
            fh.write(obj)
        else:
            json.dump(obj, fh, indent=1, sort_keys=True)
            fh.write("\n")


def db_instance(ident, cls, engine, version, multi_az, storage_type, gb, iops=None,
                throughput=None, cluster=None, lifecycle="open-source-rds-extended-support"):
    """One DBInstance as returned by rds describe-db-instances (documented shape)."""
    inst = {
        "DBInstanceIdentifier": ident,
        "DBInstanceClass": cls,
        "Engine": engine,
        "EngineVersion": version,
        "DBInstanceStatus": "available",
        "MasterUsername": SENTINEL,                       # must NOT reach the bundle
        "DBName": "synthetic_db_" + SENTINEL,             # must NOT reach the bundle
        "Endpoint": {"Address": ident + ".synthetic.eu-west-3.rds.amazonaws.com", "Port": 5432},
        "AllocatedStorage": gb,
        "MultiAZ": multi_az,
        "AvailabilityZone": "eu-west-3a",
        "StorageType": storage_type,
        "StorageEncrypted": True,
        "KmsKeyId": "arn:aws:kms:eu-west-3:000000000000:key/" + SENTINEL,
        "EngineLifecycleSupport": lifecycle,
        "TagList": [{"Key": "owner", "Value": SENTINEL}, {"Key": "env", "Value": "synthetic"}],
    }
    if iops:
        inst["Iops"] = iops
    if throughput:
        inst["StorageThroughput"] = throughput
    if cluster:
        inst["DBClusterIdentifier"] = cluster
    return inst


def aws_fixture():
    d = os.path.join(HERE, "aws-SYNTHETIC")
    instances = [
        db_instance("synthetic-pg-oversized", "db.r6g.2xlarge", "postgres", "16.4", True, "gp3", 500, 12000, 500),
        db_instance("synthetic-pg-undersized", "db.m6g.xlarge", "postgres", "15.8", False, "gp3", 100, 3000, 125),
        db_instance("synthetic-aurora-pg-writer", "db.r6g.large", "aurora-postgresql", "15.5", False, "aurora", 1, cluster="synthetic-aurora-pg"),
        db_instance("synthetic-aurora-pg-reader", "db.r6g.large", "aurora-postgresql", "15.5", False, "aurora", 1, cluster="synthetic-aurora-pg"),
        db_instance("synthetic-mysql-io1", "db.m6g.xlarge", "mysql", "8.0.36", False, "io1", 200, 12000),
        db_instance("synthetic-pg12-legacy", "db.t3.large", "postgres", "12.19", False, "gp2", 100),
    ]
    clusters = [{
        "DBClusterIdentifier": "synthetic-aurora-pg", "Engine": "aurora-postgresql", "EngineVersion": "15.5",
        "Status": "available", "MultiAZ": True, "StorageType": "aurora", "AllocatedStorage": 1,
        "EngineLifecycleSupport": "open-source-rds-extended-support",
        "MasterUsername": SENTINEL, "Endpoint": "synthetic-aurora-pg.cluster-synthetic.eu-west-3.rds.amazonaws.com",
        "TagList": [{"Key": "owner", "Value": SENTINEL}],
        "DBClusterMembers": [
            {"DBInstanceIdentifier": "synthetic-aurora-pg-writer", "IsClusterWriter": True},
            {"DBInstanceIdentifier": "synthetic-aurora-pg-reader", "IsClusterWriter": False}],
    }]
    write(d, "rds_describe_db_instances.json", {"DBInstances": instances})
    write(d, "rds_describe_db_clusters.json", {"DBClusters": clusters})
    write(d, "ec2_describe_instances.json", {"Reservations": [{"Instances": [{
        "InstanceId": "i-0synthetic00000001", "InstanceType": "m5.large", "State": {"Name": "running"},
        "Placement": {"AvailabilityZone": "eu-west-3a"}, "Architecture": "x86_64", "PlatformDetails": "Linux/UNIX",
        "PrivateIpAddress": "10.0.0.1", "KeyName": SENTINEL, "Tags": [{"Key": "owner", "Value": SENTINEL}]}]}]})
    write(d, "ec2_describe_volumes.json", {"Volumes": [{
        "VolumeId": "vol-0synthetic0000001", "VolumeType": "gp3", "Size": 100, "Iops": 3000, "Throughput": 125,
        "State": "in-use", "AvailabilityZone": "eu-west-3a", "KmsKeyId": SENTINEL,
        "Attachments": [{"InstanceId": "i-0synthetic00000001", "Device": "/dev/xvda"}],
        "Tags": [{"Key": "owner", "Value": SENTINEL}]}]})

    def s(base, amp=0, spread=0, peak=0, p95=0, unit="None", sph=None):
        spec = {"base": base, "amp": amp, "spread": spread, "peak": peak, "p95_delta": p95, "unit": unit}
        if sph is not None:
            spec = {"sum_per_hour": sph, "unit": unit}
        return spec

    cw = {}

    MIB = 1024 ** 2

    def inst(i, cpu, mem, rd, wr, conn, free, rlat=(0.0008, 0.0003, 0.0002), wlat=(0.0012, 0.0004, 0.0003),
             rtp=(8 * 1024 ** 2, 3 * 1024 ** 2, 2 * 1024 ** 2), wtp=(6 * 1024 ** 2, 2 * 1024 ** 2, 1 * 1024 ** 2)):
        k = "AWS/RDS|%s|DBInstanceIdentifier=" + i
        cw[k % "CPUUtilization"] = s(*cpu, unit="Percent")
        cw[k % "FreeableMemory"] = s(*mem, unit="Bytes")
        cw[k % "ReadIOPS"] = s(*rd, unit="Count/Second")
        cw[k % "WriteIOPS"] = s(*wr, unit="Count/Second")
        cw[k % "ReadThroughput"] = s(rtp[0], rtp[1], rtp[2], unit="Bytes/Second")
        cw[k % "WriteThroughput"] = s(wtp[0], wtp[1], wtp[2], unit="Bytes/Second")
        cw[k % "DatabaseConnections"] = s(*conn, unit="Count")
        cw[k % "FreeStorageSpace"] = s(*free, unit="Bytes")
        cw[k % "ReadLatency"] = s(rlat[0], rlat[1], rlat[2], unit="Seconds")
        cw[k % "WriteLatency"] = s(wlat[0], wlat[1], wlat[2], unit="Seconds")

    # (base, amp, spread, peak, p95_delta)
    inst("synthetic-pg-oversized", (8, 4, 3, 10, 6), (46 * GIB, 4 * GIB, 2 * GIB, 0, 0),
         (120, 60, 30, 100, 40), (200, 80, 40, 150, 50), (45, 15, 10, 25, 0), (330 * GIB, 0, 2 * GIB, 0, 0))
    inst("synthetic-pg-undersized", (62, 18, 8, 12, 8), (int(1.3 * GIB), int(0.4 * GIB), int(0.4 * GIB), 0, 0),
         (900, 300, 100, 200, 80), (700, 200, 100, 150, 60), (150, 40, 20, 30, 0), (60 * GIB, 0, 2 * GIB, 0, 0))
    inst("synthetic-aurora-pg-writer", (38, 12, 6, 10, 8), (9 * GIB, 1 * GIB, 1 * GIB, 0, 0),
         (2400, 800, 300, 400, 200), (900, 300, 100, 150, 100), (120, 40, 20, 30, 0), (0, 0, 0, 0, 0))
    inst("synthetic-aurora-pg-reader", (30, 10, 5, 8, 6), (9 * GIB, 1 * GIB, 1 * GIB, 0, 0),
         (2000, 600, 200, 300, 150), (10, 5, 2, 5, 3), (60, 20, 10, 20, 0), (0, 0, 0, 0, 0))
    inst("synthetic-mysql-io1", (40, 10, 5, 0, 5), (6 * GIB, 1 * GIB, 1 * GIB, 0, 0),
         (300, 150, 60, 150, 60), (250, 100, 50, 100, 40), (80, 20, 10, 10, 0), (120 * GIB, 0, 2 * GIB, 0, 0))
    inst("synthetic-pg12-legacy", (20, 6, 4, 6, 6), (int(3.5 * GIB), int(0.5 * GIB), int(0.3 * GIB), 0, 0),
         (80, 30, 20, 20, 15), (60, 25, 15, 15, 10), (25, 8, 5, 5, 0), (55 * GIB, 0, 1 * GIB, 0, 0))
    # Aurora cluster-level billed I/O (counts per hour) and used volume
    kc = "AWS/RDS|%s|DBClusterIdentifier=synthetic-aurora-pg"
    cw[kc % "VolumeReadIOPs"] = s(0, sph=2200000.0, unit="Count")
    cw[kc % "VolumeWriteIOPs"] = s(0, sph=800000.0, unit="Count")
    cw[kc % "VolumeBytesUsed"] = s(800 * GIB, 0, 0, unit="Bytes")
    write(d, "cloudwatch.spec.json", cw)


def k8s_fixture():
    d = os.path.join(HERE, "k8s-SYNTHETIC")
    write(d, "context", "synthetic-k8s\n")
    write(d, "nodes.psv",
          "synthetic-node-idle|m5.2xlarge|eu-west-3a|8|32780000Ki|7910m|31680000Ki\n"
          "synthetic-node-busy|m5.2xlarge|eu-west-3b|8|32780000Ki|7910m|31680000Ki\n")
    write(d, "cnpg.psv", "db|synthetic-pg-main|3|ghcr.io/cloudnative-pg/postgresql:16.4|100Gi|gp3|2|8Gi|4|8Gi\n")
    write(d, "pods.psv",
          "db|synthetic-pg-main-1|synthetic-pg-main|synthetic-node-idle|2|8Gi|4|8Gi\n"
          "db|synthetic-pg-main-2|synthetic-pg-main|synthetic-node-busy|2|8Gi|4|8Gi\n")
    write(d, "pvcs.psv",
          "db|synthetic-pg-main-1|synthetic-pg-main|100Gi|100Gi|gp3\n"
          "db|synthetic-pg-main-2|synthetic-pg-main|100Gi|100Gi|gp3\n")
    write(d, "top_nodes.txt",
          "synthetic-node-idle   640m   8%    6100Mi   20%\n"
          "synthetic-node-busy   5600m  70%   24500Mi  81%\n")
    write(d, "top_pods.txt",
          "synthetic-pg-main-1   postgres   300m   2900Mi\n"
          "synthetic-pg-main-2   postgres   4100m  7600Mi\n")
    # same cluster WITHOUT metrics-server and WITHOUT the CNPG CRD (declared-absent families)
    d2 = os.path.join(HERE, "k8s-SYNTHETIC-nometrics")
    write(d2, "context", "synthetic-k8s-bare\n")
    write(d2, "nodes.psv", "synthetic-node-idle|m5.2xlarge|eu-west-3a|8|32780000Ki|7910m|31680000Ki\n")
    write(d2, "pods.psv", "")
    write(d2, "pvcs.psv", "")


def manual_fixture():
    d = os.path.join(HERE, "manual-SYNTHETIC")
    write(d, "synthetic-vms.csv",
          "name,vcpu,ram_gb,disk_gb,monthly_cost,currency,cpu_p95_pct,ram_used_pct,engine,engine_version\n"
          "synthetic-vm-db-01,16,64,500,900,EUR,10,25,postgres,14.5\n"
          "synthetic-vm-db-02,8,32,200,450,EUR,70,80,mysql,8.0\n")


if __name__ == "__main__":
    aws_fixture()
    k8s_fixture()
    manual_fixture()
    print("fixtures written under", HERE)
