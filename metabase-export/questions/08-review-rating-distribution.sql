WITH valid_reviews AS (
 SELECT r.app_id,r.score FROM reviews r
 WHERE r.score BETWEEN 1 AND 5 AND r.review_at IS NOT NULL
 AND r.review_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND r.review_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
), totals AS (SELECT app_id,COUNT(*) n FROM valid_reviews GROUP BY app_id),
by_score AS (SELECT app_id,score,COUNT(*) n FROM valid_reviews GROUP BY app_id,score)
SELECT a.title application,'Score ' || g.score AS rating,
 100.0*COALESCE(b.n,0)/NULLIF(t.n,0) pct,COALESCE(t.n,0) review_count
FROM applications a CROSS JOIN generate_series(1,5) g(score)
LEFT JOIN totals t ON t.app_id=a.id
LEFT JOIN by_score b ON b.app_id=a.id AND b.score=g.score
WHERE a.crawl_enabled [[AND a.category={{category}}]] [[AND a.title={{application}}]]
ORDER BY a.title,g.score
