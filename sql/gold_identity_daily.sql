-- Gold: daily activity per identity. The baseline a reviewer reads before trusting an alert.
CREATE OR REPLACE TABLE gold_identity_daily AS
SELECT
  account_id,
  actor,
  identity_type,
  CAST(event_time AS DATE)                         AS activity_date,
  count(*)                                         AS api_calls,
  count(*) FILTER (WHERE NOT read_only)            AS write_calls,
  count(*) FILTER (WHERE error_code IS NOT NULL)   AS failed_calls,
  count(DISTINCT source_ip)                        AS distinct_ips,
  count(DISTINCT event_source)                     AS distinct_services,
  min(event_time)                                  AS first_seen,
  max(event_time)                                  AS last_seen
FROM silver_events
GROUP BY ALL;
