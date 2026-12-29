WITH params AS (SELECT make_interval(hours => {{bucket_hours}}) stride)
SELECT date_bin(p.stride,r.review_at,TIMESTAMPTZ '2000-01-01 00:00:00+00') bucket,
 a.title application,count(*) review_count
FROM reviews r JOIN applications a ON a.id=r.app_id CROSS JOIN params p
WHERE a.crawl_enabled AND r.score BETWEEN 1 AND 5 AND r.review_at IS NOT NULL
AND r.review_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
AND r.review_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
[[AND a.category={{category}}]] [[AND a.title={{application}}]]
GROUP BY bucket,a.title ORDER BY bucket,application
