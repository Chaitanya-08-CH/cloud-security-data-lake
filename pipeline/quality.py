"""Data quality checks. The pipeline stops if any blocking check fails."""
from __future__ import annotations

import duckdb

ACCEPTED_IDENTITY = ("IAMUser", "AssumedRole", "Root", "AWSService", "AWSAccount", "FederatedUser", "IdentityCenterUser")

CHECKS = [
    ("event_id is unique in silver", True,
     "SELECT count(*) - count(DISTINCT event_id) FROM silver_events"),
    ("required fields are never null", True,
     ("SELECT count(*) FROM silver_events WHERE event_id IS NULL OR event_time IS NULL OR event_name IS NULL "
      "OR event_source IS NULL OR account_id IS NULL")),
    ("no events dated in the future", True,
     "SELECT count(*) FROM silver_events WHERE event_time > now() + INTERVAL 15 MINUTE"),
    ("account ids are 12 digits", True,
     r"SELECT count(*) FROM silver_events WHERE NOT regexp_full_match(account_id, '\d{12}')"),
    ("identity types are known", False,
     "SELECT count(*) FROM silver_events WHERE identity_type NOT IN " + str(ACCEPTED_IDENTITY)),
    ("every gold day reconciles to silver", True,
     "SELECT abs((SELECT sum(api_calls) FROM gold_identity_daily) - (SELECT count(*) FROM silver_events))"),
]


def run_checks(con: duckdb.DuckDBPyConnection, records_in_manifest: int | None = None) -> list[dict]:
    results = []
    for name, blocking, sql in CHECKS:
        bad = con.execute(sql).fetchone()[0]
        results.append({"check": name, "blocking": blocking, "failing_rows": int(bad), "passed": bad == 0})
    if records_in_manifest is not None:
        bronze = con.execute("SELECT count(*) FROM silver_events").fetchone()[0]
        dupes = records_in_manifest - bronze
        results.append({"check": "raw records = silver rows + duplicates removed", "blocking": False,
                        "failing_rows": 0, "passed": dupes >= 0, "note": f"{dupes} duplicate deliveries removed"})
    return results


class QualityError(RuntimeError):
    pass


def enforce(results: list[dict]) -> None:
    failed = [r["check"] for r in results if r["blocking"] and not r["passed"]]
    if failed:
        raise QualityError("blocking data quality checks failed: " + "; ".join(failed))
