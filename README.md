# Cloud security data lake

A small, working data pipeline that turns raw AWS CloudTrail logs into security findings.
Raw logs land in a bronze layer, get cleaned into silver, and are modeled into gold tables
that SQL detection rules run against. Data quality checks gate every run.

```mermaid
flowchart LR
  A[CloudTrail .json.gz<br/>S3 folder layout] --> B[Ingest<br/>Python + PyArrow]
  B -->|bad files| Q[Quarantine]
  B --> C[(Bronze<br/>Parquet by date)]
  C --> D[Silver<br/>DuckDB, deduplicated]
  D --> E[Quality gate]
  E --> F[(Gold<br/>identity activity,<br/>detections)]
  F --> G[HTML report]
```

## What it does

| Stage | What happens |
|---|---|
| Ingest (bronze) | Reads CloudTrail files in the same folder layout CloudTrail writes to S3. Flattens every record into one fixed schema and writes Parquet partitioned by event date. A manifest of file hashes makes re-runs incremental and idempotent. Corrupt files are copied to `quarantine/` with the reason. |
| Silver | Removes duplicate deliveries (CloudTrail can deliver an event more than once) by `eventID`. |
| Gold | `gold_identity_daily`: calls, writes, failures, IPs and services per identity per day. `gold_detections`: output of every detection rule. Both exported to Parquet. |
| Quality gate | Unique event IDs, no nulls in required fields, no future timestamps, valid account IDs, gold reconciles to silver. A blocking failure stops the run before detections. |
| Detections | One SQL file per rule in `sql/detections/`, each tagged with severity and MITRE ATT&CK technique. |
| Report | `output/report.html` plus `output/run_summary.json`. |

## Detection rules

| Rule | Severity | MITRE ATT&CK |
|---|---|---|
| IAM change that grants admin or another user's keys | critical | T1098 |
| CloudTrail logging stopped, deleted or changed | critical | T1562.008 |
| Repeated failed console sign-ins from one IP | high | T1110 |
| Root account used | high | T1078.004 |
| S3 bucket opened to the public | high | T1530 |
| Console sign-in without MFA | medium | T1078 |
| Burst of access-denied calls | medium | T1580 |

Adding a rule means adding one `.sql` file with an `id`, `title`, `severity` and `mitre` header.

## Run it

```bash
make setup        # virtualenv + dependencies
make sample       # generate synthetic logs, run the pipeline, write output/report.html
make test         # lint + tests
```

To run on your own logs, copy a CloudTrail S3 prefix locally (for example
`aws s3 sync s3://<trail-bucket>/AWSLogs/ data/raw/AWSLogs/`) and run `make run`.

## Results on the sample data

The sample generator (`pipeline/generate.py`) writes 7 days of synthetic activity for 3 accounts
and injects 7 known attack scenarios, one duplicate re-delivery and one corrupt upload. On that data:

- 8,518 records from 5,332 files loaded, 5 duplicate deliveries removed, 8,513 unique events
- the corrupt file was quarantined, all blocking quality checks passed
- all 7 injected attacks were detected, with no alerts on the normal activity
- a full run takes under a second on a laptop

These numbers describe synthetic data only. The tests (`tests/`) check the same ground truth on every commit.

## Design choices

- **DuckDB + Parquet** keeps it serverless and cheap; the same SQL runs on Athena or Spark with small changes.
- **Rules as SQL files** so security analysts can review and add detections without touching Python.
- **Burst rules group events into sessions** (a new burst starts after a quiet gap), so an alert shows only the burst, not every unrelated error from that identity.
- **Fail closed on data quality**: detections never run on data that failed a blocking check.

## Next steps

- Read directly from S3 with incremental listing, and schedule with EventBridge or Airflow.
- Add GuardDuty and VPC Flow Logs as sources.
- Send critical findings to Slack or a ticket queue.
