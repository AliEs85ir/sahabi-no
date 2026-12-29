WITH base AS (
  SELECT a.title AS application, n.scenario,
    split_part(n.scenario, '_', 1) AS direction,
    split_part(n.scenario, '_', 2) AS file_size,
    n.handshake_rtt_avg, n.overhead_ratio,
    n.retransmission_count, n.tcp_reset_drops, n.zero_window_event_count,
    n.total_transferred_bytes, n.total_payload_bytes
  FROM network_metrics n JOIN applications a ON a.id = n.app_id
  WHERE 1=1
    [[AND a.title = {{application}}]]
    [[AND split_part(n.scenario, '_', 2) = {{file_size}}]]
    [[AND split_part(n.scenario, '_', 1) = {{direction}}]]
), values_long AS (
  SELECT b.application, b.scenario, b.direction, b.file_size,
    v.metric, v.unit, v.value
  FROM base b CROSS JOIN LATERAL (VALUES
    ('Handshake RTT', 'seconds', b.handshake_rtt_avg::numeric),
    ('Overhead', 'percent', 100.0 * b.overhead_ratio::numeric),
    ('Retransmissions', 'count', b.retransmission_count::numeric),
    ('TCP resets', 'count', b.tcp_reset_drops::numeric),
    ('Zero Window events', 'count', b.zero_window_event_count::numeric),
    ('Transferred bytes', 'bytes', b.total_transferred_bytes::numeric),
    ('Payload bytes', 'bytes', b.total_payload_bytes::numeric)
  ) AS v(metric, unit, value)
)
SELECT application, scenario, direction, file_size, metric, unit,
  COUNT(value) AS observation_count, AVG(value) AS mean,
  PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY value) AS median,
  VAR_POP(value) AS variance, STDDEV_POP(value) AS stddev,
  MAX(value) - MIN(value) AS range,
  CASE WHEN metric IN ('Handshake RTT','Overhead') AND AVG(value) <> 0
    THEN 100.0 * STDDEV_POP(value) / AVG(value) END AS cv_pct
FROM values_long
GROUP BY application, scenario, direction, file_size, metric, unit
ORDER BY application, scenario, metric
