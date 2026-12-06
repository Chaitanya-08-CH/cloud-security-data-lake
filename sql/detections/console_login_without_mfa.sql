-- id: console_login_without_mfa
-- title: Console sign-in without MFA
-- severity: medium
-- mitre: T1078 Valid Accounts
SELECT account_id, actor, min(event_time) AS first_seen, max(event_time) AS last_seen,
       count(*) AS event_count, 'from ' || string_agg(DISTINCT source_ip, ', ') AS evidence
FROM silver_events
WHERE event_name = 'ConsoleLogin'
  AND json_extract_string(response_elements, '$.ConsoleLogin') = 'Success'
  AND coalesce(json_extract_string(additional_event_data, '$.MFAUsed'), 'No') = 'No'
GROUP BY account_id, actor
