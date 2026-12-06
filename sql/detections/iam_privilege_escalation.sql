-- id: iam_privilege_escalation
-- title: IAM change that grants admin or another user's keys
-- severity: critical
-- mitre: T1098 Account Manipulation
SELECT account_id, actor, min(event_time) AS first_seen, max(event_time) AS last_seen, count(*) AS event_count,
       string_agg(event_name || ' on ' || coalesce(json_extract_string(request_parameters, '$.userName'),
                  json_extract_string(request_parameters, '$.roleName'), '?'), '; ') AS evidence
FROM silver_events
WHERE error_code IS NULL AND (
     (event_name IN ('AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy')
        AND json_extract_string(request_parameters, '$.policyArn') LIKE '%/AdministratorAccess')
  OR (event_name IN ('CreateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile')
        AND json_extract_string(request_parameters, '$.userName') IS DISTINCT FROM actor)
)
GROUP BY account_id, actor
