WITH observed AS (
  SELECT a.title AS application, m.scraped_at, m.id,
    m.real_installs::numeric AS current_installs,
    FIRST_VALUE(m.real_installs::numeric) OVER (PARTITION BY a.id ORDER BY m.scraped_at, m.id) AS initial_installs,
    COUNT(*) OVER (PARTITION BY a.id) AS observation_count
  FROM app_metrics m JOIN applications a ON a.id = m.app_id
  WHERE a.crawl_enabled AND m.real_installs IS NOT NULL AND m.real_installs >= 0
    AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
    AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
    [[AND a.category = {{category}}]] [[AND a.title = {{application}}]]
)
SELECT scraped_at AS observed_at, application,
  CASE WHEN observation_count >= 2 AND initial_installs <> 0
    THEN 100.0 * current_installs / initial_installs END AS normalized_index
FROM observed
ORDER BY observed_at, application, id
