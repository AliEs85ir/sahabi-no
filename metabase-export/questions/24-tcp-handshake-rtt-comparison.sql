SELECT a.title AS application, n.scenario,
       COUNT(n.handshake_rtt_avg) AS observations,
       AVG(n.handshake_rtt_avg) * 1000 AS mean_rtt_ms,
       PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY n.handshake_rtt_avg) * 1000 AS median_rtt_ms,
       MIN(n.handshake_rtt_avg) * 1000 AS min_rtt_ms,
       MAX(n.handshake_rtt_avg) * 1000 AS max_rtt_ms
FROM network_metrics n JOIN applications a ON a.id = n.app_id
WHERE 1=1 [[AND a.title = {{application}}]] [[AND n.scenario = {{scenario}}]]
GROUP BY a.title, n.scenario
ORDER BY a.title, n.scenario
