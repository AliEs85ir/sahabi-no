WITH grouped AS (
  SELECT a.title AS application,
    split_part(n.scenario, '_', 2) AS file_size,
    split_part(n.scenario, '_', 1) AS direction,
    COUNT(*) AS observations,
    PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY n.handshake_rtt_avg) AS median_rtt_seconds,
    AVG(100.0 * n.overhead_ratio::numeric) AS mean_overhead_pct,
    AVG(n.retransmission_count::numeric) AS mean_retransmissions,
    AVG(n.tcp_reset_drops::numeric) AS mean_tcp_resets,
    AVG(n.zero_window_event_count::numeric) AS mean_zero_window_events
  FROM network_metrics n JOIN applications a ON a.id=n.app_id
  WHERE split_part(n.scenario, '_', 1) IN ('upload','download')
    [[AND a.title = {{application}}]]
    [[AND split_part(n.scenario, '_', 2) = {{file_size}}]]
  GROUP BY a.title, split_part(n.scenario, '_', 2), split_part(n.scenario, '_', 1)
), paired AS (
  SELECT application, file_size,
    MAX(observations) FILTER (WHERE direction='upload') AS upload_observations,
    MAX(observations) FILTER (WHERE direction='download') AS download_observations,
    MAX(median_rtt_seconds) FILTER (WHERE direction='upload') AS upload_median_rtt_seconds,
    MAX(median_rtt_seconds) FILTER (WHERE direction='download') AS download_median_rtt_seconds,
    MAX(mean_overhead_pct) FILTER (WHERE direction='upload') AS upload_mean_overhead_pct,
    MAX(mean_overhead_pct) FILTER (WHERE direction='download') AS download_mean_overhead_pct,
    MAX(mean_retransmissions) FILTER (WHERE direction='upload') AS upload_mean_retransmissions,
    MAX(mean_retransmissions) FILTER (WHERE direction='download') AS download_mean_retransmissions,
    MAX(mean_tcp_resets) FILTER (WHERE direction='upload') AS upload_mean_tcp_resets,
    MAX(mean_tcp_resets) FILTER (WHERE direction='download') AS download_mean_tcp_resets,
    MAX(mean_zero_window_events) FILTER (WHERE direction='upload') AS upload_mean_zero_window_events,
    MAX(mean_zero_window_events) FILTER (WHERE direction='download') AS download_mean_zero_window_events
  FROM grouped GROUP BY application,file_size
)
SELECT *,
  upload_median_rtt_seconds-download_median_rtt_seconds AS delta_rtt_seconds,
  upload_mean_overhead_pct-download_mean_overhead_pct AS delta_overhead_pp,
  upload_mean_retransmissions-download_mean_retransmissions AS delta_retransmissions,
  upload_mean_tcp_resets-download_mean_tcp_resets AS delta_tcp_resets,
  upload_mean_zero_window_events-download_mean_zero_window_events AS delta_zero_window_events
FROM paired ORDER BY application,file_size
