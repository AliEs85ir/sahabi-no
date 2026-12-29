WITH metric_rows AS (
 SELECT DISTINCT ON (m.app_id) m.app_id,m.score store_rating
 FROM app_metrics m JOIN applications a ON a.id=m.app_id
 WHERE a.crawl_enabled AND m.score BETWEEN 0 AND 5
 AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
 ORDER BY m.app_id,m.scraped_at DESC,m.id DESC
), review_totals AS (
 SELECT r.app_id,avg(r.score::numeric) review_rating,count(*) review_count
 FROM reviews r JOIN applications a ON a.id=r.app_id
 WHERE a.crawl_enabled AND r.score BETWEEN 1 AND 5 AND r.review_at IS NOT NULL
 AND r.review_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND r.review_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
 GROUP BY r.app_id
)
SELECT a.title application,a.category,m.store_rating,r.review_rating,r.review_count,
 r.review_rating-m.store_rating rating_difference
FROM applications a LEFT JOIN metric_rows m ON m.app_id=a.id
LEFT JOIN review_totals r ON r.app_id=a.id
WHERE a.crawl_enabled ORDER BY a.title
