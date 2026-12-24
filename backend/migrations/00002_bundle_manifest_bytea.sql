-- +goose Up
ALTER TABLE rule_bundles ALTER COLUMN manifest TYPE BYTEA USING convert_to(manifest::text, 'UTF8');

-- +goose Down
ALTER TABLE rule_bundles ALTER COLUMN manifest TYPE JSONB USING convert_from(manifest, 'UTF8')::jsonb;
