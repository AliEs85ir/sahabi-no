WITH valid_reviews AS (
 SELECT r.app_id,r.score::numeric AS score
 FROM reviews r
 WHERE r.score BETWEEN 1 AND 5 AND r.review_at IS NOT NULL
 AND r.review_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND r.review_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
), stats AS (
 SELECT app_id,COUNT(*) review_count,AVG(score) avg_score,STDDEV_POP(score) stddev_pop_score,
 COUNT(*) FILTER (WHERE score=1) n1,COUNT(*) FILTER (WHERE score=2) n2,
 COUNT(*) FILTER (WHERE score=3) n3,COUNT(*) FILTER (WHERE score=4) n4,
 COUNT(*) FILTER (WHERE score=5) n5
 FROM valid_reviews GROUP BY app_id
)
SELECT a.title application,a.category,COALESCE(s.review_count,0) review_count,
 100.0*s.n1/NULLIF(s.review_count,0) pct_1,
 100.0*s.n2/NULLIF(s.review_count,0) pct_2,
 100.0*s.n3/NULLIF(s.review_count,0) pct_3,
 100.0*s.n4/NULLIF(s.review_count,0) pct_4,
 100.0*s.n5/NULLIF(s.review_count,0) pct_5,
 100.0*(s.n4+s.n5)/NULLIF(s.review_count,0) pct_satisfied,
 100.0*(s.n1+s.n2)/NULLIF(s.review_count,0) pct_dissatisfied,
 100.0*s.n3/NULLIF(s.review_count,0) pct_neutral,
 s.avg_score,s.stddev_pop_score
FROM applications a LEFT JOIN stats s ON s.app_id=a.id
WHERE a.crawl_enabled [[AND a.category={{category}}]] [[AND a.title={{application}}]]
ORDER BY a.title
