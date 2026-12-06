-- id: s3_bucket_made_public
-- title: S3 bucket opened to the public
-- severity: high
-- mitre: T1530 Data from Cloud Storage
SELECT account_id, actor, min(event_time) AS first_seen, max(event_time) AS last_seen, count(*) AS event_count,
       string_agg(DISTINCT json_extract_string(request_parameters, '$.bucketName'), ', ') AS evidence
FROM silver_events
WHERE error_code IS NULL AND (
     (event_name = 'PutBucketAcl' AND request_parameters LIKE '%global/AllUsers%')
  OR (event_name = 'PutBucketPolicy' AND request_parameters LIKE '%"Principal": "*"%')
  OR event_name = 'DeleteBucketPublicAccessBlock'
)
GROUP BY account_id, actor
