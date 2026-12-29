SELECT a.title AS application, n.scenario,
       COUNT(n.overhead_ratio) AS observations,
       AVG(n.overhead_ratio) * 100 AS mean_overhead_pct,
       PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY n.overhead_ratio) * 100 AS median_overhead_pct,
       MIN(n.overhead_ratio) * 100 AS min_overhead_pct,
       MAX(n.overhead_ratio) * 100 AS max_overhead_pct
FROM network_metrics n JOIN applications a ON a.id = n.app_id
WHERE 1=1 [[AND a.title = {{application}}]] [[AND n.scenario = {{scenario}}]]
GROUP BY a.title, n.scenario
ORDER BY a.title, n.scenario
