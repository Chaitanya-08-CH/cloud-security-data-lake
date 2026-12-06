-- id: access_denied_burst
-- title: Burst of access-denied calls (permission probing)
-- severity: medium
-- mitre: T1580 Cloud Infrastructure Discovery
-- Group each identity's AccessDenied errors into bursts (a new burst starts after 30 quiet minutes)
-- and flag bursts of 10 or more.
WITH denied AS (
  SELECT account_id, actor, event_time, event_name,
         CASE WHEN event_time - lag(event_time) OVER w > INTERVAL 30 MINUTE
                   OR lag(event_time) OVER w IS NULL THEN 1 ELSE 0 END AS new_burst
  FROM silver_events
  WHERE error_code IN ('AccessDenied', 'UnauthorizedOperation', 'AccessDeniedException')
  WINDOW w AS (PARTITION BY account_id, actor ORDER BY event_time)
), bursts AS (
  SELECT *, sum(new_burst) OVER (PARTITION BY account_id, actor ORDER BY event_time) AS burst_id FROM denied
)
SELECT account_id, actor, min(event_time) AS first_seen, max(event_time) AS last_seen,
       count(*) AS event_count, string_agg(DISTINCT event_name, ', ') AS evidence
FROM bursts
GROUP BY account_id, actor, burst_id
HAVING count(*) >= 10
