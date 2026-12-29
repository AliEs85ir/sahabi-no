# Demo data snapshot

This snapshot contains real numeric observations from the running project database, exported on 2026-12-29 UTC. All timestamps are UTC. It is intended for public release after the accompanying validation check.

| File | Rows | Content |
| --- | ---: | --- |
| `applications.csv` | 17 | Public app names, package names, categories and activation flags |
| `app_metrics.csv` | 855 | Historic install, rating and app metadata observations |
| `reviews.csv` | 38,382 | Only app link, score, thumbs-up count and timestamps |
| `network_metrics.csv` | 24 | Final analyzer metrics for each experiment |

Application, app metric and network row IDs have been reassigned locally in this snapshot. Review IDs are new `demo-review-*` values. User names and review text are omitted. Review `review_at` and `scraped_at` are rounded down to the UTC hour. This preserves daily or coarser counts and scores, but can change hourly boundary counts, event ordering within an hour and results of minute-level filters. Missing timestamps remain missing.

Network `pcap_filename` values are synthetic `demo-capture-*` labels. `pcap_hash` values are SHA-256 hashes of those labels, solely to satisfy the existing unique schema constraint; they are **not** hashes of raw captures. These fields cannot identify or retrieve PCAP files. The 24 rows represent two apps, four scenarios per app and three runs per scenario. The anonymized label does not retain the run number.

The app metric observations span **2026-12-26 09:45 to 2026-12-29 11:22 UTC**. The underlying reviews span **2020-11-01 17:00 to 2026-12-28 11:00 UTC** after hour reduction. Network results were analyzed on **2026-12-27 14:36–14:37 UTC**. The supplied PDF is dated **1405/10/03** (2026-12-24), so this snapshot was collected later and its observation window is not the PDF's reporting window. Older review publication dates do not indicate that the crawler had been collecting since 2020.

The CSV files alone are not a database restore procedure. Dashboard reconstruction and demo loading are separate future work.
