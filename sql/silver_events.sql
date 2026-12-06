-- Silver: one row per CloudTrail event. CloudTrail can deliver an event more than once,
-- so keep the first copy of each event_id.
CREATE OR REPLACE TABLE silver_events AS
SELECT * EXCLUDE (rn) FROM (
  SELECT *, row_number() OVER (PARTITION BY event_id ORDER BY ingested_at, source_file) AS rn
  FROM read_parquet('{bronze}/**/*.parquet', hive_partitioning = true)
) WHERE rn = 1;
