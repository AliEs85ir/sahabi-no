SELECT n.scenario,
       a.title || ' / ' || v.metric AS series,
       AVG(v.events) AS mean_events_per_capture
FROM network_metrics n JOIN applications a ON a.id = n.app_id
CROSS JOIN LATERAL (VALUES
  ('Retransmissions', n.retransmission_count),
  ('TCP resets', n.tcp_reset_drops),
  ('Zero Window', n.zero_window_event_count)
) AS v(metric, events)
WHERE 1=1 [[AND a.title = {{application}}]] [[AND n.scenario = {{scenario}}]]
GROUP BY a.title, n.scenario, v.metric
ORDER BY n.scenario, series
