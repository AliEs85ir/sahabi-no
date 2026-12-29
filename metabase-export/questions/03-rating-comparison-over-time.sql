WITH params AS (SELECT make_interval(hours => {{bucket_hours}}) stride),
metric_rows AS (
 SELECT a.id app_id,a.title,a.category,m.score,m.scraped_at,m.id metric_id,
 date_bin(p.stride,m.scraped_at,TIMESTAMPTZ '2000-01-01 00:00:00+00') bucket
 FROM app_metrics m JOIN applications a ON a.id=m.app_id CROSS JOIN params p
 WHERE a.crawl_enabled AND m.score BETWEEN 0 AND 5
 AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
 [[AND a.category={{category}}]] [[AND a.title={{application}}]]
), metrics AS (
 SELECT DISTINCT ON (app_id,bucket) app_id,title,category,bucket,score store_rating
 FROM metric_rows ORDER BY app_id,bucket,scraped_at DESC,metric_id DESC
), review_bins AS (
 SELECT a.id app_id,a.title,a.category,
 date_bin(p.stride,r.review_at,TIMESTAMPTZ '2000-01-01 00:00:00+00') bucket,
 avg(r.score::numeric) review_rating,count(*) review_count
 FROM reviews r JOIN applications a ON a.id=r.app_id CROSS JOIN params p
 WHERE a.crawl_enabled AND r.score BETWEEN 1 AND 5 AND r.review_at IS NOT NULL
 AND r.review_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND r.review_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
 [[AND a.category={{category}}]] [[AND a.title={{application}}]]
 GROUP BY a.id,a.title,a.category,bucket
), combined AS (
 SELECT coalesce(m.bucket,r.bucket) bucket,coalesce(m.title,r.title) application,
 m.store_rating,r.review_rating
 FROM metrics m FULL OUTER JOIN review_bins r ON m.app_id=r.app_id AND m.bucket=r.bucket
)
SELECT bucket,application || ' - ' || measure AS series,rating
FROM combined CROSS JOIN LATERAL (VALUES ('Store',store_rating),('Reviews',review_rating)) v(measure,rating)
WHERE rating IS NOT NULL ORDER BY bucket,series
