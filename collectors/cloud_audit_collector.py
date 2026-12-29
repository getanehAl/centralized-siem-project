#!/usr/bin/env python3
"""Cloud audit collector (source_type=cloud) - works WITHOUT a cloud account.

Inputs (use any combination):
  --simulate N     generate N realistic AWS CloudTrail-format records (sign-ins, IAM/key changes, security-group changes)
  --input-dir DIR  ingest CloudTrail JSON exports ({"Records":[...]} files, optionally .json.gz) or Azure Activity Log JSON
  --aws-lookup     OPTIONAL live mode: boto3 cloudtrail.lookup_events (only if you ever have AWS credentials; boto3 not required otherwise)
Every record, whatever its origin, goes through the same normalize() into flat JSON lines written to
$COLLECTOR_LOG_DIR/cloud.json.log (read by the SIEM). Duplicates are prevented with state/cloud_state.json (seen event IDs).

Normalized fields: timestamp, source_type, cloud_provider, event_action, event_outcome, user, srcip,
                   cloud_service, cloud_region, resource, detail, raw_id
"""
import argparse
import glob
import gzip
import json
import os
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

USERS = ["alice", "bob", "carol", "ci-deploy", "admin-svc"]
INTERNAL_IPS = ["10.1.1.50", "10.1.1.51", "10.1.1.52"]
EXTERNAL_IPS = ["203.0.113.20", "198.51.100.77", "192.0.2.15"]
REGIONS = ["us-east-1", "eu-west-1", "af-south-1"]


# ---------------------------------------------------------------- normalization
def _cidr_detail(req):
    try:
        items = req["ipPermissions"]["items"]
        parts = []
        for p in items:
            port = p.get("fromPort", "any")
            for r in p.get("ipRanges", {}).get("items", []):
                parts.append(f'cidr={r.get("cidrIp")} port={port}')
        return "; ".join(parts)
    except (KeyError, TypeError):
        return ""


def normalize_cloudtrail(rec):
    ident = rec.get("userIdentity") or {}
    action = rec.get("eventName", "unknown")
    outcome = "failure" if rec.get("errorCode") else "success"
    if action == "ConsoleLogin":
        outcome = "success" if (rec.get("responseElements") or {}).get("ConsoleLogin") == "Success" else "failure"
    req = rec.get("requestParameters") or {}
    return {
        "timestamp": rec.get("eventTime"), "source_type": "cloud", "cloud_provider": "aws",
        "event_action": action, "event_outcome": outcome,
        "user": ident.get("userName") or ident.get("arn") or ident.get("type", "unknown"),
        "srcip": rec.get("sourceIPAddress"), "cloud_service": rec.get("eventSource"),
        "cloud_region": rec.get("awsRegion"),
        "resource": req.get("groupId") or req.get("userName") or req.get("roleName") or "",
        "detail": _cidr_detail(req) or rec.get("errorMessage", ""), "raw_id": rec.get("eventID"),
    }


def normalize_azure(rec):
    ok = str(rec.get("resultType", "")).lower() in ("success", "succeeded", "start", "accept")
    return {
        "timestamp": rec.get("time") or rec.get("eventTimestamp"), "source_type": "cloud", "cloud_provider": "azure",
        "event_action": (rec.get("operationName") or "unknown").split("/")[-1],
        "event_outcome": "success" if ok else "failure",
        "user": rec.get("caller") or rec.get("identity", "unknown"), "srcip": rec.get("callerIpAddress"),
        "cloud_service": rec.get("category", "Administrative"), "cloud_region": rec.get("location", ""),
        "resource": rec.get("resourceId", ""), "detail": "", "raw_id": rec.get("correlationId") or rec.get("operationId"),
    }


def normalize(rec):
    return normalize_azure(rec) if "operationName" in rec else normalize_cloudtrail(rec)


# ---------------------------------------------------------------- inputs
def simulate(n):
    """Realistic CloudTrail-format records (same shape as a real export)."""
    out = []
    for _ in range(n):
        user = random.choice(USERS)
        t = datetime.now(timezone.utc) - timedelta(seconds=random.randint(0, 90))
        base = {"eventVersion": "1.08", "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "awsRegion": random.choice(REGIONS),
                "eventID": str(uuid.uuid4()), "userIdentity": {"type": "IAMUser", "userName": user,
                                                                "arn": f"arn:aws:iam::123456789012:user/{user}"},
                "sourceIPAddress": random.choice(INTERNAL_IPS)}
        kind = random.choices(["signin_ok", "signin_fail", "iam", "sg_ok", "sg_open", "read"], [30, 10, 8, 8, 4, 40])[0]
        if kind.startswith("signin"):
            base.update(eventSource="signin.amazonaws.com", eventName="ConsoleLogin",
                        responseElements={"ConsoleLogin": "Success" if kind == "signin_ok" else "Failure"})
            if kind == "signin_fail":
                base["sourceIPAddress"] = random.choice(EXTERNAL_IPS)
        elif kind == "iam":
            name = random.choice(["CreateAccessKey", "AttachUserPolicy", "CreateUser", "AddUserToGroup"])
            base.update(eventSource="iam.amazonaws.com", eventName=name, requestParameters={"userName": random.choice(USERS)})
        elif kind.startswith("sg"):
            cidr = "0.0.0.0/0" if kind == "sg_open" else "10.1.1.0/24"
            base.update(eventSource="ec2.amazonaws.com", eventName="AuthorizeSecurityGroupIngress",
                        requestParameters={"groupId": "sg-0abc1234", "ipPermissions": {"items": [
                            {"fromPort": random.choice([22, 443, 3389]), "ipRanges": {"items": [{"cidrIp": cidr}]}}]}})
        else:
            base.update(eventSource="s3.amazonaws.com", eventName=random.choice(["GetObject", "ListBuckets", "DescribeInstances"]))
        out.append(base)
    return out


def read_input_dir(path):
    recs = []
    for f in sorted(glob.glob(os.path.join(path, "*.json")) + glob.glob(os.path.join(path, "*.json.gz"))):
        opener = gzip.open if f.endswith(".gz") else open
        with opener(f, "rt") as fh:
            data = json.load(fh)
        recs.extend(data.get("Records", []) if isinstance(data, dict) else data)
    return recs


def aws_lookup(hours=1):
    try:
        import boto3  # optional dependency, only for live AWS mode
    except ImportError:
        sys.exit("boto3 is not installed (pip install boto3) - only needed for --aws-lookup")
    client = boto3.client("cloudtrail")
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    recs = []
    for page in client.get_paginator("lookup_events").paginate(StartTime=start):
        recs.extend(json.loads(e["CloudTrailEvent"]) for e in page["Events"])
    return recs


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--simulate", type=int, default=0, metavar="N")
    ap.add_argument("--input-dir")
    ap.add_argument("--aws-lookup", action="store_true")
    ap.add_argument("--out-dir", help="override COLLECTOR_LOG_DIR")
    ap.add_argument("--state-dir", help="override COLLECTOR_STATE_DIR")
    a = ap.parse_args()
    common.load_env()
    log = common.get_logger("cloud_collector")
    out = os.path.join(a.out_dir or os.environ.get("COLLECTOR_LOG_DIR", "/var/log/siem-collectors"), "cloud.json.log")
    state_path = os.path.join(a.state_dir or os.environ.get("COLLECTOR_STATE_DIR", "/opt/siem-project/state"), "cloud_state.json")

    raw = []
    if a.simulate:
        raw += simulate(a.simulate)
    if a.input_dir and os.path.isdir(a.input_dir):
        raw += read_input_dir(a.input_dir)
    if a.aws_lookup:
        raw += aws_lookup()

    state = common.read_state(state_path, {"seen": []})
    seen = set(state["seen"])
    events = []
    for rec in raw:
        ev = normalize(rec)
        if not ev.get("raw_id") or ev["raw_id"] in seen:
            continue
        seen.add(ev["raw_id"])
        events.append({k: v for k, v in ev.items() if v not in (None, "")})
    common.append_jsonl(out, events)
    common.write_state(state_path, {"seen": list(seen)[-20000:]})   # bounded memory
    log.info("read %d records, wrote %d new events to %s", len(raw), len(events), out)


if __name__ == "__main__":
    main()
