import gzip
import json

import duckdb
import pytest

from pipeline import ingest, quality, transform
from pipeline.generate import generate
from pipeline.run import run


@pytest.fixture(scope="module")
def lake(tmp_path_factory):
    root = tmp_path_factory.mktemp("lake")
    truth = generate(root / "raw", days=3, per_account_per_day=120, seed=7)
    result = run(root / "raw", root / "lake", root / "out")
    return root, truth, result


def test_every_injected_attack_is_detected(lake):
    _, truth, result = lake
    found = {(d["rule_id"], d["account_id"], d["actor"]) for d in result["detection_rows"]}
    for s in truth:
        assert (s.rule_id, s.account, s.actor) in found, f"missed {s}"


def test_no_detections_on_normal_activity(lake):
    _, truth, result = lake
    expected = {(s.rule_id, s.account, s.actor) for s in truth}
    extra = [d for d in result["detection_rows"] if (d["rule_id"], d["account_id"], d["actor"]) not in expected]
    assert extra == []


def test_duplicates_removed_and_corrupt_file_quarantined(lake):
    root, _, result = lake
    assert result["ingest"]["files_quarantined"] == 1
    assert result["ingest"]["records_loaded"] - result["silver_rows"] == 5
    assert (root / "lake" / "quarantine").exists()


def test_rerun_is_incremental_and_idempotent(lake):
    root, _, first = lake
    again = run(root / "raw", root / "lake", root / "out")
    assert again["ingest"]["records_loaded"] == 0
    assert again["ingest"]["files_skipped"] == first["ingest"]["files_seen"]  # quarantined file is remembered too
    assert again["silver_rows"] == first["silver_rows"]


def test_new_file_is_picked_up(lake, tmp_path):
    root, _, first = lake
    new = root / "raw" / "AWSLogs" / "111111111111" / "CloudTrail" / "us-east-1" / "late.json.gz"
    rec = {"eventVersion": "1.09", "eventID": "late-0001", "eventTime": "2026-11-02T10:00:00Z",
           "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "recipientAccountId": "111111111111",
           "userIdentity": {"type": "IAMUser", "userName": "alice", "accountId": "111111111111"}, "readOnly": True}
    with gzip.open(new, "wt") as fh:
        json.dump({"Records": [rec]}, fh)
    again = run(root / "raw", root / "lake", root / "out")
    assert again["ingest"]["records_loaded"] == 1
    assert again["silver_rows"] == first["silver_rows"] + 1


def test_flatten_rejects_records_missing_required_fields():
    with pytest.raises(ValueError):
        ingest.flatten({"eventID": "x"}, "f", None)


def test_quality_gate_blocks_bad_data():
    con = duckdb.connect()
    con.execute("CREATE TABLE silver_events AS SELECT 'a' AS event_id, now() AS event_time, 'X' AS event_name, "
                "'s' AS event_source, 'not-an-account' AS account_id, 'IAMUser' AS identity_type")
    con.execute("CREATE TABLE gold_identity_daily AS SELECT 1 AS api_calls")
    with pytest.raises(quality.QualityError):
        quality.enforce(quality.run_checks(con))


def test_every_rule_has_metadata():
    rules = transform.load_rules()
    assert len(rules) >= 7
    assert all(r["mitre"].startswith("T") for r in rules)


def test_burst_rules_report_only_the_burst(lake):
    _, _, result = lake
    burst = [d for d in result["detection_rows"] if d["rule_id"] == "access_denied_burst"]
    assert len(burst) == 1 and burst[0]["event_count"] == 15
    brute = [d for d in result["detection_rows"] if d["rule_id"] == "brute_force_console_login"]
    assert len(brute) == 1 and brute[0]["event_count"] == 8
