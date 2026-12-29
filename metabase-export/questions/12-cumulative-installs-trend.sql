WITH binned AS (
  SELECT a.title AS application, a.category,
    DATE_BIN(make_interval(hours => {{granularity_hours}}), m.scraped_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bin_at,
    m.scraped_at, m.id, m.real_installs,
    ROW_NUMBER() OVER (PARTITION BY a.id, DATE_BIN(make_interval(hours => {{granularity_hours}}), m.scraped_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') ORDER BY m.scraped_at DESC, m.id DESC) AS rn
  FROM app_metrics m JOIN applications a ON a.id = m.app_id
  WHERE a.crawl_enabled AND m.real_installs IS NOT NULL AND m.real_installs >= 0
    AND m.scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
    AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
    [[AND a.category = {{category}}]] [[AND a.title = {{application}}]]
)
SELECT bin_at, application, real_installs
FROM binned WHERE rn = 1
ORDER BY bin_at, application
