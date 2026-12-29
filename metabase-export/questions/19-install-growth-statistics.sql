WITH ranked AS (
  SELECT m.app_id, m.real_installs::numeric AS installs, m.scraped_at,
    ROW_NUMBER() OVER (PARTITION BY m.app_id ORDER BY m.scraped_at, m.id) AS first_rank,
    ROW_NUMBER() OVER (PARTITION BY m.app_id ORDER BY m.scraped_at DESC, m.id DESC) AS last_rank
  FROM app_metrics m
  WHERE m.real_installs IS NOT NULL AND m.real_installs >= 0
    AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
    AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
), summary AS (
  SELECT app_id, COUNT(*) AS observation_count,
    MIN(scraped_at) AS first_observed_at, MAX(scraped_at) AS last_observed_at,
    MAX(installs) FILTER (WHERE first_rank = 1) AS initial_installs,
    MAX(installs) FILTER (WHERE last_rank = 1) AS final_installs
  FROM ranked GROUP BY app_id
)
SELECT a.title AS application, a.category,
  COALESCE(s.observation_count, 0) AS observation_count,
  s.first_observed_at, s.last_observed_at,
  EXTRACT(EPOCH FROM s.last_observed_at - s.first_observed_at) / 3600 AS observation_duration_hours,
  s.initial_installs, s.final_installs,
  CASE WHEN s.observation_count >= 2 THEN s.final_installs - s.initial_installs END AS absolute_growth,
  CASE WHEN s.observation_count >= 2 AND s.initial_installs <> 0
    THEN 100.0 * (s.final_installs - s.initial_installs) / s.initial_installs END AS relative_growth_pct,
  CASE WHEN s.observation_count >= 2 AND s.initial_installs <> 0
    THEN 100.0 * s.final_installs / s.initial_installs END AS final_normalized_index
FROM applications a LEFT JOIN summary s ON s.app_id = a.id
WHERE a.crawl_enabled [[AND a.category = {{category}}]] [[AND a.title = {{application}}]]
ORDER BY a.title
