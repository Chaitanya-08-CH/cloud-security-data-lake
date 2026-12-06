"""Run the whole pipeline: ingest (bronze), transform (silver, gold), quality gate, detections, report."""
from __future__ import annotations

import argparse
import json
import time
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from pipeline import ingest, quality, report, transform


def run(raw_dir: Path, lake_dir: Path, out_dir: Path, source_label: str = "") -> dict:
    t0 = time.perf_counter()
    stats = ingest.ingest(raw_dir, lake_dir)
    con = duckdb.connect(str(lake_dir / "lake.duckdb"))
    try:
        transform.build(con, lake_dir)
        manifest = json.loads((lake_dir / "state" / "manifest.json").read_text())
        loaded_records = sum(v.get("records", 0) for v in manifest.values() if v["status"] == "loaded")
        checks = quality.run_checks(con, loaded_records)
        quality.enforce(checks)
        detections = transform.detect(con)
        transform.export(con, lake_dir)
        silver_rows = con.execute("SELECT count(*) FROM silver_events").fetchone()[0]
        top = con.execute("""SELECT account_id, actor, identity_type, sum(api_calls), sum(failed_calls), max(distinct_ips)
                             FROM gold_identity_daily GROUP BY ALL ORDER BY 4 DESC LIMIT 10""").fetchall()
    finally:
        con.close()
    seconds = round(time.perf_counter() - t0, 2)
    summary = {"ingest": stats, "silver_rows": silver_rows, "detections": len(detections),
               "quality_passed": all(c["passed"] for c in checks), "seconds": seconds}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "run_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    report.render(out_dir / "report.html", generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
                  source=source_label or str(raw_dir), ingest=stats, silver_rows=silver_rows,
                  detections=detections, quality=checks, top=top, seconds=seconds)
    return {**summary, "detection_rows": detections}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raw", default="data/raw", help="folder of CloudTrail .json.gz files (S3 layout)")
    p.add_argument("--lake", default="data/lake")
    p.add_argument("--out", default="output")
    p.add_argument("--sample", action="store_true", help="generate synthetic sample logs into --raw first")
    a = p.parse_args()
    label = ""
    if a.sample:
        from pipeline.generate import generate
        truth = generate(Path(a.raw))
        label = f"synthetic sample logs with {len(truth)} injected attack scenarios"
    res = run(Path(a.raw), Path(a.lake), Path(a.out), label)
    s = res["ingest"]
    print(f"loaded {s['records_loaded']:,} records from {s['files_loaded']} files "
          f"({s['files_skipped']} skipped, {s['files_quarantined']} quarantined)")
    print(f"silver: {res['silver_rows']:,} unique events, quality passed: {res['quality_passed']}")
    print(f"detections: {res['detections']}")
    for d in res["detection_rows"]:
        print(f"  [{d['severity']}] {d['title']}: {d['actor']} in {d['account_id']}")
    print(f"report: {Path(a.out) / 'report.html'}  ({res['seconds']}s)")


if __name__ == "__main__":
    main()
