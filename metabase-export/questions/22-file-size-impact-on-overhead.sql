WITH grouped AS (
  SELECT a.title AS application,
    split_part(n.scenario, '_', 1) AS direction,
    split_part(n.scenario, '_', 2) AS file_size,
    AVG(100.0 * n.overhead_ratio::numeric) AS mean_overhead_pct,
    COUNT(n.overhead_ratio) AS observations
  FROM network_metrics n JOIN applications a ON a.id = n.app_id
  WHERE split_part(n.scenario, '_', 2) IN ('1mb','10mb')
    [[AND a.title = {{application}}]]
    [[AND split_part(n.scenario, '_', 1) = {{direction}}]]
  GROUP BY a.title, split_part(n.scenario, '_', 1), split_part(n.scenario, '_', 2)
)
SELECT application, direction, application || ' / ' || direction AS app_direction,
  MAX(mean_overhead_pct) FILTER (WHERE file_size='1mb') AS overhead_1mb_pct,
  MAX(mean_overhead_pct) FILTER (WHERE file_size='10mb') AS overhead_10mb_pct,
  MAX(mean_overhead_pct) FILTER (WHERE file_size='10mb') -
    MAX(mean_overhead_pct) FILTER (WHERE file_size='1mb') AS delta_10mb_minus_1mb_pp,
  MAX(observations) FILTER (WHERE file_size='1mb') AS observations_1mb,
  MAX(observations) FILTER (WHERE file_size='10mb') AS observations_10mb
FROM grouped GROUP BY application, direction
ORDER BY application, direction
