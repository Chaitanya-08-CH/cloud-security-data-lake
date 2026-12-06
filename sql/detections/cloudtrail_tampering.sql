-- id: cloudtrail_tampering
-- title: CloudTrail logging stopped, deleted or changed
-- severity: critical
-- mitre: T1562.008 Impair Defenses: Disable Cloud Logs
SELECT account_id, actor, min(event_time) AS first_seen, max(event_time) AS last_seen,
       count(*) AS event_count, string_agg(event_name, ', ') AS evidence
FROM silver_events
WHERE event_source = 'cloudtrail.amazonaws.com'
  AND event_name IN ('StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors')
  AND error_code IS NULL
GROUP BY account_id, actor
