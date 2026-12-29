SELECT a.title AS application, n.scenario, n.analyzed_at,
       n.handshake_rtt_avg * 1000 AS handshake_rtt_ms,
       n.retransmission_count, n.zero_window_event_count,
       n.tcp_reset_drops, n.total_transferred_bytes,
       n.total_payload_bytes, n.overhead_ratio * 100 AS overhead_pct,
       n.dominant_server_port
FROM network_metrics n JOIN applications a ON a.id = n.app_id
WHERE 1=1 [[AND a.title = {{application}}]] [[AND n.scenario = {{scenario}}]]
ORDER BY a.title, n.scenario, n.analyzed_at DESC, n.id DESC
