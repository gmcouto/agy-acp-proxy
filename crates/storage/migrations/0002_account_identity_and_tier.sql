-- Add log-discovered email and auto-detected subscription tier columns.

ALTER TABLE accounts ADD COLUMN discovered_email TEXT;
ALTER TABLE accounts ADD COLUMN detected_tier TEXT;
