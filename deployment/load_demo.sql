\set ON_ERROR_STOP on
BEGIN;
TRUNCATE applications, app_metrics, reviews, network_metrics RESTART IDENTITY CASCADE;
COPY applications (id, title, package_name, category, crawl_enabled, network_analysis_enabled, created_at, updated_at)
  FROM '/demo-data/applications.csv' WITH (FORMAT csv, HEADER true);
COPY app_metrics (id, app_id, min_installs, real_installs, score, ratings, reviews_count, version, ad_supported, store_updated_at, scraped_at)
  FROM '/demo-data/app_metrics.csv' WITH (FORMAT csv, HEADER true);
COPY reviews (review_id, app_id, score, thumbs_up_count, review_at, scraped_at)
  FROM '/demo-data/reviews.csv' WITH (FORMAT csv, HEADER true);
COPY network_metrics (id, app_id, scenario, pcap_filename, pcap_hash, handshake_rtt_avg, retransmission_count, zero_window_event_count, tcp_reset_drops, total_transferred_bytes, total_payload_bytes, overhead_ratio, dominant_server_port, analyzed_at)
  FROM '/demo-data/network_metrics.csv' WITH (FORMAT csv, HEADER true);
SELECT setval(pg_get_serial_sequence('applications', 'id'), (SELECT max(id) FROM applications));
SELECT setval(pg_get_serial_sequence('app_metrics', 'id'), (SELECT max(id) FROM app_metrics));
SELECT setval(pg_get_serial_sequence('network_metrics', 'id'), (SELECT max(id) FROM network_metrics));
COMMIT;
