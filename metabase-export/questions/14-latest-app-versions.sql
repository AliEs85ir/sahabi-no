WITH latest AS (
  SELECT DISTINCT ON (m.app_id) m.app_id, m.version, m.store_updated_at, m.scraped_at, m.real_installs, m.min_installs
  FROM app_metrics m
  WHERE m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
    AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
    AND m.version IS NOT NULL AND BTRIM(m.version) <> ''
  ORDER BY m.app_id, m.scraped_at DESC, m.id DESC
)
SELECT a.title AS application, a.category, l.version AS latest_version,
  l.store_updated_at, l.scraped_at, l.real_installs, l.min_installs
FROM applications a LEFT JOIN latest l ON l.app_id = a.id
WHERE a.crawl_enabled [[AND a.category = {{category}}]] [[AND a.title = {{application}}]]
ORDER BY a.title
