BEGIN;

ALTER TABLE applications
    ADD COLUMN crawl_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN network_analysis_enabled BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE applications SET crawl_enabled = COALESCE(is_active, FALSE);

INSERT INTO applications (title, package_name, category, network_analysis_enabled)
VALUES
    ('Eitaa', 'ir.eitaa.messenger', 'Messaging', TRUE),
    ('Bale', 'ir.nasim', 'Messaging', TRUE)
ON CONFLICT (package_name) DO UPDATE
    SET network_analysis_enabled = TRUE;

ALTER TABLE applications DROP COLUMN is_active;

COMMIT;
