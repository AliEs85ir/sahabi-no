# Metabase analysis export

Exported from the running Metabase API on 2026-12-29. The seven Sahabino dashboards and 28 saved native SQL questions were selected from the project collections. Their titles, descriptions, filter labels, chart axes and column labels are in Persian. The unrelated bundled sample-data collection was excluded.

- `questions/*.sql`: SQL source, one file per saved question.
- `questions/*.json`: question name, display type, visualization settings, SQL template tags and parameters.
- `dashboards/*.json`: dashboard parameters, display options, card layout, card visualization overrides and parameter mappings. The `question` value references a filename stem in `questions/`.
- `manifest.json`: expected counts.
- `collections.json`: Persian names of the parent collection and four subject collections.

There are 29 dashboard card placements referencing the 28 questions. No Metabase account, session or credential is exported. `database_id` in question metadata identifies the source Metabase database entry and must be rebound in a fresh instance. This export is documentation and input for a later reconstruction step, not an importable Metabase backup.

Stable `source_id` and `original_name` fields let the provisioning script update older English demo items without duplicating them. The filenames, SQL, technical template-tag names and card references remain stable. Some category values and chart legend values are produced by the original SQL or source data and remain English; changing them would alter the SQL or data rather than display settings.

Nineteen SQL files contain `CURRENT_TIMESTAMP` relative date defaults. Without explicit historical date filters, some charts will become empty after the snapshot ages. During dashboard reconstruction, set an appropriate fixed default period spanning the demo observation window or revise those query defaults. The original SQL is retained here unchanged for provenance.
