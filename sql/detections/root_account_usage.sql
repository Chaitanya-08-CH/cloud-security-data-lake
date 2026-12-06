-- id: root_account_usage
-- title: Root account used
-- severity: high
-- mitre: T1078.004 Valid Accounts: Cloud Accounts
SELECT account_id, 'root' AS actor, min(event_time) AS first_seen, max(event_time) AS last_seen,
       count(*) AS event_count, string_agg(DISTINCT event_name, ', ') AS evidence
FROM silver_events
WHERE identity_type = 'Root' AND event_type <> 'AwsServiceEvent'
GROUP BY account_id
