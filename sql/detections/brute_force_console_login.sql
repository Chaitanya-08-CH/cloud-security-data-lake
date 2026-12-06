-- id: brute_force_console_login
-- title: Repeated failed console sign-ins from one IP
-- severity: high
-- mitre: T1110 Brute Force
-- Group failed sign-ins per source IP into bursts (a new burst starts after 10 quiet minutes)
-- and flag bursts of 5 or more.
WITH fails AS (
  SELECT account_id, source_ip, actor, event_time,
         CASE WHEN event_time - lag(event_time) OVER w > INTERVAL 10 MINUTE
                   OR lag(event_time) OVER w IS NULL THEN 1 ELSE 0 END AS new_burst
  FROM silver_events
  WHERE event_name = 'ConsoleLogin'
    AND json_extract_string(response_elements, '$.ConsoleLogin') = 'Failure'
  WINDOW w AS (PARTITION BY account_id, source_ip ORDER BY event_time)
), bursts AS (
  SELECT *, sum(new_burst) OVER (PARTITION BY account_id, source_ip ORDER BY event_time) AS burst_id FROM fails
)
SELECT account_id, source_ip AS actor, min(event_time) AS first_seen, max(event_time) AS last_seen,
       count(*) AS event_count, 'targeted ' || string_agg(DISTINCT actor, ', ') AS evidence
FROM bursts
GROUP BY account_id, source_ip, burst_id
HAVING count(*) >= 5
