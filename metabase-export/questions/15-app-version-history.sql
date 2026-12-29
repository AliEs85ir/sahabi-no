WITH observed AS (
  SELECT a.id AS app_id, a.title AS application, a.category,
    m.id, m.version, m.scraped_at, m.store_updated_at,
    LAG(m.version) OVER (PARTITION BY a.id ORDER BY m.scraped_at, m.id) AS previous_version
  FROM app_metrics m JOIN applications a ON a.id = m.app_id
  WHERE a.crawl_enabled AND m.version IS NOT NULL AND BTRIM(m.version) <> ''
    AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
    [[AND a.category = {{category}}]] [[AND a.title = {{application}}]]
)
SELECT application, category, previous_version, version AS new_version,
  scraped_at AS observed_at, store_updated_at
FROM observed
WHERE previous_version IS NOT NULL AND version IS DISTINCT FROM previous_version
  AND scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
ORDER BY observed_at DESC, application
