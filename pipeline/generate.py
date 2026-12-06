"""Generate synthetic AWS CloudTrail logs, laid out the way CloudTrail writes them to S3.

Normal activity is mixed with known attack scenarios, so the detections can be tested
against ground truth. Everything here is synthetic: no real accounts, users or IPs.
"""
from __future__ import annotations

import gzip
import json
import random
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

ACCOUNTS = ["111111111111", "222222222222", "333333333333"]
REGIONS = ["us-east-1", "us-east-2", "us-west-2"]
USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
ROLES = ["ci-deployer", "data-reader", "lambda-exec"]
OFFICE_IPS = ["198.51.100.10", "198.51.100.11", "198.51.100.12"]
ATTACKER_IP = "203.0.113.66"
UA = ["aws-cli/2.17.0 Python/3.12", "console.amazonaws.com", "Boto3/1.34.0 Python/3.12", "aws-sdk-go/1.50.0"]

# (eventSource, eventName, readOnly)
NORMAL_CALLS = [
    ("s3.amazonaws.com", "GetObject", True), ("s3.amazonaws.com", "PutObject", False),
    ("s3.amazonaws.com", "ListBuckets", True), ("ec2.amazonaws.com", "DescribeInstances", True),
    ("ec2.amazonaws.com", "DescribeSecurityGroups", True), ("iam.amazonaws.com", "ListUsers", True),
    ("iam.amazonaws.com", "GetRole", True), ("sts.amazonaws.com", "AssumeRole", True),
    ("lambda.amazonaws.com", "Invoke", False), ("dynamodb.amazonaws.com", "Query", True),
    ("kms.amazonaws.com", "Decrypt", True), ("cloudwatch.amazonaws.com", "PutMetricData", False),
]


@dataclass
class Scenario:
    """Ground truth for one injected attack: which detection should fire, and on what."""
    rule_id: str
    account: str
    actor: str


def _iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _identity(account: str, user: str | None = None, role: str | None = None, root: bool = False) -> dict:
    if root:
        return {"type": "Root", "principalId": account, "arn": f"arn:aws:iam::{account}:root", "accountId": account}
    if role:
        return {"type": "AssumedRole", "principalId": f"AROAEXAMPLE:{role}", "accountId": account,
                "arn": f"arn:aws:sts::{account}:assumed-role/{role}/session",
                "sessionContext": {"sessionIssuer": {"type": "Role", "userName": role,
                                                     "arn": f"arn:aws:iam::{account}:role/{role}"}}}
    return {"type": "IAMUser", "principalId": f"AIDAEXAMPLE{user.upper()}", "accountId": account,
            "arn": f"arn:aws:iam::{account}:user/{user}", "userName": user}


def _record(ts, account, region, source, name, identity, ip, read_only, **extra) -> dict:
    rec = {
        "eventVersion": "1.09", "userIdentity": identity, "eventTime": _iso(ts),
        "eventSource": source, "eventName": name, "awsRegion": region, "sourceIPAddress": ip,
        "userAgent": extra.pop("ua", random.choice(UA)), "eventID": str(uuid.UUID(int=random.getrandbits(128))),
        "readOnly": read_only, "eventType": extra.pop("event_type", "AwsApiCall"),
        "managementEvent": True, "recipientAccountId": account,
    }
    rec.update(extra)
    return rec


def _normal_events(rng: random.Random, day: datetime, account: str, n: int) -> list[dict]:
    out = []
    for _ in range(n):
        ts = day + timedelta(seconds=rng.randint(8 * 3600, 19 * 3600))
        src, name, ro = rng.choice(NORMAL_CALLS)
        if rng.random() < 0.35:
            ident = _identity(account, role=rng.choice(ROLES))
        else:
            ident = _identity(account, user=rng.choice(USERS))
        extra = {}
        if rng.random() < 0.01:  # ordinary permission misses happen
            extra = {"errorCode": "AccessDenied", "errorMessage": "User is not authorized to perform this action"}
        out.append(_record(ts, account, rng.choice(REGIONS), src, name, ident, rng.choice(OFFICE_IPS), ro, **extra))
    # a few normal console logins with MFA
    for user in rng.sample(USERS, 4):
        ts = day + timedelta(hours=8, minutes=rng.randint(0, 90))
        out.append(_record(ts, account, "us-east-1", "signin.amazonaws.com", "ConsoleLogin", _identity(account, user=user),
                           rng.choice(OFFICE_IPS), False, ua="Mozilla/5.0", event_type="AwsConsoleSignIn",
                           responseElements={"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "Yes"}))
    return out


def _attacks(start: datetime) -> tuple[list[dict], list[Scenario]]:
    """Inject one of each attack pattern on fixed days, with ground truth."""
    a0, a1, a2 = ACCOUNTS
    recs, truth = [], []
    d = lambda days, h, m=0: start + timedelta(days=days, hours=h, minutes=m)

    # 1. Brute force: 8 failed console logins for one user from one IP in 6 minutes, then a success without MFA
    for i in range(8):
        recs.append(_record(d(1, 2, i // 2), a0, "us-east-1", "signin.amazonaws.com", "ConsoleLogin",
                            _identity(a0, user="bob"), ATTACKER_IP, False, ua="Mozilla/5.0", event_type="AwsConsoleSignIn",
                            responseElements={"ConsoleLogin": "Failure"}, errorMessage="Failed authentication",
                            additionalEventData={"MFAUsed": "No"}))
    truth.append(Scenario("brute_force_console_login", a0, ATTACKER_IP))
    recs.append(_record(d(1, 2, 7), a0, "us-east-1", "signin.amazonaws.com", "ConsoleLogin", _identity(a0, user="bob"),
                        ATTACKER_IP, False, ua="Mozilla/5.0", event_type="AwsConsoleSignIn",
                        responseElements={"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "No"}))
    truth.append(Scenario("console_login_without_mfa", a0, "bob"))

    # 2. Privilege escalation: bob attaches AdministratorAccess to himself and makes a key for another user
    recs.append(_record(d(1, 2, 12), a0, "us-east-1", "iam.amazonaws.com", "AttachUserPolicy", _identity(a0, user="bob"),
                        ATTACKER_IP, False, requestParameters={"userName": "bob",
                        "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    recs.append(_record(d(1, 2, 14), a0, "us-east-1", "iam.amazonaws.com", "CreateAccessKey", _identity(a0, user="bob"),
                        ATTACKER_IP, False, requestParameters={"userName": "grace"}))
    truth.append(Scenario("iam_privilege_escalation", a0, "bob"))

    # 3. Defense evasion: logging stopped
    recs.append(_record(d(1, 2, 20), a0, "us-east-1", "cloudtrail.amazonaws.com", "StopLogging", _identity(a0, user="bob"),
                        ATTACKER_IP, False, requestParameters={"name": "org-trail"}))
    truth.append(Scenario("cloudtrail_tampering", a0, "bob"))

    # 4. Root account used (account 2)
    recs.append(_record(d(3, 23, 40), a1, "us-east-1", "iam.amazonaws.com", "CreateUser", _identity(a1, root=True),
                        "192.0.2.44", False, requestParameters={"userName": "backup-admin"}))
    truth.append(Scenario("root_account_usage", a1, "root"))

    # 5. S3 bucket made public (account 3)
    recs.append(_record(d(4, 15, 5), a2, "us-east-2", "s3.amazonaws.com", "PutBucketAcl",
                        _identity(a2, role="ci-deployer"), "198.51.100.12", False,
                        requestParameters={"bucketName": "customer-exports", "AccessControlPolicy": {
                            "AccessControlList": {"Grant": [{"Grantee": {
                                "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}}}))
    truth.append(Scenario("s3_bucket_made_public", a2, "ci-deployer"))

    # 6. Discovery: a role probing permissions it does not have, 15 AccessDenied in 20 minutes
    for i in range(15):
        recs.append(_record(d(5, 3, i), a1, "us-west-2", random.choice(["iam.amazonaws.com", "ec2.amazonaws.com",
                            "secretsmanager.amazonaws.com"]), random.choice(["ListRoles", "DescribeInstances",
                            "ListSecrets", "GetSecretValue"]), _identity(a1, role="data-reader"), ATTACKER_IP, True,
                            errorCode="AccessDenied", errorMessage="not authorized"))
    truth.append(Scenario("access_denied_burst", a1, "data-reader"))
    return recs, truth


def generate(out_dir: Path, days: int = 7, per_account_per_day: int = 400, seed: int = 42,
             start: datetime | None = None, inject_dirty: bool = True) -> list[Scenario]:
    """Write CloudTrail-style .json.gz files under out_dir. Returns the injected ground truth."""
    rng = random.Random(seed)
    random.seed(seed)
    start = start or datetime(2026, 11, 1, tzinfo=UTC)
    attacks, truth = _attacks(start)
    all_recs = attacks[:]
    for day_i in range(days):
        day = start + timedelta(days=day_i)
        for acct in ACCOUNTS:
            all_recs += _normal_events(rng, day, acct, per_account_per_day)

    # group into files the way CloudTrail does: per account, region, ~5 minute window
    buckets: dict[tuple, list[dict]] = {}
    for r in all_recs:
        ts = datetime.strptime(r["eventTime"], "%Y-%m-%dT%H:%M:%SZ")
        key = (r["recipientAccountId"], r["awsRegion"], ts.strftime("%Y/%m/%d"), ts.strftime("%Y%m%dT%H") + f"{ts.minute // 5 * 5:02d}Z")
        buckets.setdefault(key, []).append(r)

    files = []
    for (acct, region, ymd, stamp), recs in buckets.items():
        path = out_dir / "AWSLogs" / acct / "CloudTrail" / region / ymd / f"{acct}_CloudTrail_{region}_{stamp}_{rng.getrandbits(32):08x}.json.gz"
        path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(path, "wt") as fh:
            json.dump({"Records": recs}, fh)
        files.append((path, recs))

    if inject_dirty:
        # CloudTrail can deliver the same event twice; and files can arrive truncated.
        dup_path, dup_recs = files[0]
        redelivered = dup_path.with_name(dup_path.name.replace(".json.gz", "_redelivered.json.gz"))
        with gzip.open(redelivered, "wt") as fh:
            json.dump({"Records": dup_recs[:5]}, fh)
        broken = dup_path.with_name("corrupt_upload.json.gz")
        with gzip.open(broken, "wt") as fh:
            fh.write('{"Records": [{"eventVersion": "1.09", "eventTi')
    return truth


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", default="data/raw")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--events", type=int, default=400, help="normal events per account per day")
    a = p.parse_args()
    t = generate(Path(a.out), a.days, a.events)
    print(f"Wrote synthetic CloudTrail logs to {a.out} with {len(t)} injected attack scenarios")
