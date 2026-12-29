SELECT n.scenario,
       a.title || ' / ' || v.metric AS series,
       AVG(v.bytes) / 1048576.0 AS mean_mib
FROM network_metrics n JOIN applications a ON a.id = n.app_id
CROSS JOIN LATERAL (VALUES
  ('Transferred', n.total_transferred_bytes),
  ('Payload', n.total_payload_bytes)
) AS v(metric, bytes)
WHERE 1=1 [[AND a.title = {{application}}]] [[AND n.scenario = {{scenario}}]]
GROUP BY a.title, n.scenario, v.metric
ORDER BY n.scenario, series
