"""Silver and gold layers, plus detections, built with DuckDB SQL."""
from __future__ import annotations

import re
from pathlib import Path

import duckdb

SQL_DIR = Path(__file__).resolve().parent.parent / "sql"
META = re.compile(r"^--\s*(id|title|severity|mitre):\s*(.+)$", re.MULTILINE)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load_rules() -> list[dict]:
    rules = []
    for path in sorted((SQL_DIR / "detections").glob("*.sql")):
        text = path.read_text()
        meta = dict(META.findall(text))
        missing = {"id", "title", "severity", "mitre"} - meta.keys()
        if missing:
            raise ValueError(f"{path.name} is missing header fields {missing}")
        rules.append({**meta, "sql": text})
    return rules


def build(con: duckdb.DuckDBPyConnection, lake_dir: Path) -> None:
    bronze = (lake_dir / "bronze").as_posix()
    con.execute((SQL_DIR / "silver_events.sql").read_text().format(bronze=bronze))
    con.execute((SQL_DIR / "gold_identity_daily.sql").read_text())


def detect(con: duckdb.DuckDBPyConnection) -> list[dict]:
    """Run every rule and store results in gold_detections."""
    con.execute("""CREATE OR REPLACE TABLE gold_detections (
        rule_id VARCHAR, title VARCHAR, severity VARCHAR, mitre VARCHAR, account_id VARCHAR, actor VARCHAR,
        first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ, event_count BIGINT, evidence VARCHAR)""")
    for rule in load_rules():
        con.execute(f"""INSERT INTO gold_detections
            SELECT ?, ?, ?, ?, account_id, actor, first_seen, last_seen, event_count, evidence
            FROM ({rule['sql']})""", [rule["id"], rule["title"], rule["severity"], rule["mitre"]])
    rows = con.execute("SELECT * FROM gold_detections ORDER BY first_seen").fetchall()
    cols = [d[0] for d in con.description]
    out = [dict(zip(cols, r)) for r in rows]
    out.sort(key=lambda d: (SEVERITY_ORDER.get(d["severity"], 9), d["first_seen"]))
    return out


def export(con: duckdb.DuckDBPyConnection, lake_dir: Path) -> None:
    gold = lake_dir / "gold"
    gold.mkdir(parents=True, exist_ok=True)
    for t in ("gold_identity_daily", "gold_detections"):
        con.execute(f"COPY {t} TO '{(gold / t).as_posix()}.parquet' (FORMAT parquet)")
