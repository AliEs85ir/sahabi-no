SELECT a.title AS application, n.scenario,
  split_part(n.scenario, '_', 1) AS direction,
  split_part(n.scenario, '_', 2) AS file_size,
  COUNT(n.handshake_rtt_avg) AS rtt_observations,
  AVG(n.handshake_rtt_avg::numeric) AS mean_rtt_seconds,
  STDDEV_POP(n.handshake_rtt_avg::numeric) AS stddev_rtt_seconds,
  CASE WHEN AVG(n.handshake_rtt_avg::numeric) <> 0
    THEN 100.0 * STDDEV_POP(n.handshake_rtt_avg::numeric) / AVG(n.handshake_rtt_avg::numeric) END AS rtt_cv_pct
FROM network_metrics n JOIN applications a ON a.id = n.app_id
WHERE 1=1
 [[AND a.title = {{application}}]]
 [[AND split_part(n.scenario, '_', 2) = {{file_size}}]]
 [[AND split_part(n.scenario, '_', 1) = {{direction}}]]
GROUP BY a.title, n.scenario
ORDER BY rtt_cv_pct DESC NULLS LAST, a.title, n.scenario
