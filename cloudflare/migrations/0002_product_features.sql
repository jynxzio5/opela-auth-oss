-- Per-product feature scopes (JSON object). Missing/NULL = legacy defaults (all on).
ALTER TABLE products ADD COLUMN featuresJson TEXT;
