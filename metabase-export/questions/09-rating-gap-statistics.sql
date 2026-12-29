WITH observations AS (
 SELECT a.id app_id,a.title application,a.category,m.id metric_id,m.scraped_at,m.score::numeric store_rating,
 x.recent_review_rating,x.review_count,x.review_variance,
 x.recent_review_rating-m.score::numeric rating_gap
 FROM app_metrics m JOIN applications a ON a.id=m.app_id
 LEFT JOIN LATERAL (
  SELECT AVG(r.score::numeric) recent_review_rating,COUNT(*) review_count,
  VAR_POP(r.score::numeric) review_variance
  FROM reviews r WHERE r.app_id=m.app_id AND r.score BETWEEN 1 AND 5
  AND r.review_at IS NOT NULL
  AND r.review_at > m.scraped_at-make_interval(hours => {{window_hours}})
  AND r.review_at <= m.scraped_at
 ) x ON TRUE
 WHERE a.crawl_enabled AND m.score BETWEEN 0 AND 5 AND m.scraped_at IS NOT NULL
 AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
 AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
 [[AND a.category={{category}}]] [[AND a.title={{application}}]]
), latest AS (
 SELECT DISTINCT ON (app_id) * FROM observations WHERE rating_gap IS NOT NULL
 ORDER BY app_id,scraped_at DESC,metric_id DESC
), gap_stats AS (
 SELECT app_id,AVG(rating_gap) mean_gap,VAR_POP(rating_gap) gap_variance,
 100.0*COUNT(*) FILTER (WHERE rating_gap<0)/NULLIF(COUNT(rating_gap),0) pct_negative,
 COUNT(rating_gap) valid_observations
 FROM observations GROUP BY app_id
)
SELECT a.title application,a.category,l.scraped_at latest_crawl_at,
 l.store_rating latest_store_rating,l.recent_review_rating latest_recent_review_rating,
 l.review_count latest_review_count,l.review_variance latest_review_variance,
 l.rating_gap latest_rating_gap,g.mean_gap,g.gap_variance,g.pct_negative,
 COALESCE(g.valid_observations,0) valid_observations
FROM applications a LEFT JOIN latest l ON l.app_id=a.id
LEFT JOIN gap_stats g ON g.app_id=a.id
WHERE a.crawl_enabled [[AND a.category={{category}}]] [[AND a.title={{application}}]]
ORDER BY a.title
