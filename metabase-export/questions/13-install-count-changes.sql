WITH binned AS (
  SELECT a.id AS app_id, a.title AS application, a.category,
    DATE_BIN(make_interval(hours => {{granularity_hours}}), m.scraped_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') AS bin_at,
    m.scraped_at, m.id, m.real_installs,
    ROW_NUMBER() OVER (PARTITION BY a.id, DATE_BIN(make_interval(hours => {{granularity_hours}}), m.scraped_at, TIMESTAMPTZ '2000-01-01 00:00:00+00') ORDER BY m.scraped_at DESC, m.id DESC) AS rn
  FROM app_metrics m JOIN applications a ON a.id = m.app_id
  WHERE a.crawl_enabled AND m.real_installs IS NOT NULL AND m.real_installs >= 0
    AND m.scraped_at < [[{{end_date}} --]] CURRENT_TIMESTAMP
    [[AND a.category = {{category}}]] [[AND a.title = {{application}}]]
), observed AS (
  SELECT app_id, application, category, bin_at, scraped_at, real_installs,
    LAG(bin_at) OVER (PARTITION BY app_id ORDER BY bin_at) AS previous_bin_at,
    LAG(scraped_at) OVER (PARTITION BY app_id ORDER BY bin_at) AS previous_scraped_at,
    LAG(real_installs) OVER (PARTITION BY app_id ORDER BY bin_at) AS previous_real_installs
  FROM binned WHERE rn = 1
), changes AS (
  SELECT *, real_installs - previous_real_installs AS install_change,
    EXTRACT(EPOCH FROM scraped_at - previous_scraped_at) / 3600 AS observation_gap_hours,
    EXTRACT(EPOCH FROM bin_at - previous_bin_at) / (3600 * {{granularity_hours}}) AS gap_bins
  FROM observed
)
SELECT bin_at, application, category, scraped_at, real_installs,
  previous_scraped_at, previous_real_installs, install_change, observation_gap_hours, gap_bins,
  CASE WHEN gap_bins = 1 THEN install_change ELSE NULL END AS contiguous_install_change
FROM changes
WHERE scraped_at >= [[{{start_date}} --]] CURRENT_TIMESTAMP - INTERVAL '7 days'
ORDER BY bin_at, application
