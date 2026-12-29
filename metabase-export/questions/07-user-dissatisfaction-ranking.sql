WITH valid_reviews AS (
 SELECT r.app_id,r.score FROM reviews r
 WHERE r.score BETWEEN 1 AND 5 AND r.review_at IS NOT NULL
 AND r.review_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND r.review_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
), stats AS (
 SELECT app_id,COUNT(*) review_count,COUNT(*) FILTER (WHERE score IN (1,2)) dissatisfied_count
 FROM valid_reviews GROUP BY app_id
)
SELECT a.title application,COALESCE(s.review_count,0) review_count,
 100.0*s.dissatisfied_count/NULLIF(s.review_count,0) pct_dissatisfied
FROM applications a LEFT JOIN stats s ON s.app_id=a.id
WHERE a.crawl_enabled [[AND a.category={{category}}]] [[AND a.title={{application}}]]
ORDER BY pct_dissatisfied DESC NULLS LAST,a.title
