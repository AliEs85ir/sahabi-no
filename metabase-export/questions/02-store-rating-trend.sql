WITH ranked AS (
 SELECT a.title application,a.category,
 date_bin(make_interval(hours => {{bucket_hours}}),m.scraped_at,TIMESTAMPTZ '2000-01-01 00:00:00+00') bucket,
 m.score store_rating,
 row_number() OVER (PARTITION BY a.id,date_bin(make_interval(hours => {{bucket_hours}}),m.scraped_at,TIMESTAMPTZ '2000-01-01 00:00:00+00') ORDER BY m.scraped_at DESC,m.id DESC) rn
 FROM app_metrics m JOIN applications a ON a.id=m.app_id
 WHERE a.crawl_enabled AND m.score BETWEEN 0 AND 5
 AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
 [[AND a.category={{category}}]] [[AND a.title={{application}}]]
)
SELECT bucket,application,store_rating FROM ranked WHERE rn=1 ORDER BY bucket,application
