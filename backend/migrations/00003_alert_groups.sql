-- +goose Up
ALTER TABLE alerts ADD COLUMN group_key TEXT GENERATED ALWAYS AS (md5(rule_key || '|' || coalesce(process_name,'') || '|' || coalesce(parent_process,'') || '|' ||
  regexp_replace(regexp_replace(coalesce(cmdline,''), '[0-9a-fA-F-]{8,}', '#', 'g'), '[0-9]+', '#', 'g'))) STORED;
ALTER TABLE alerts ADD COLUMN is_novel BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX idx_alerts_group ON alerts(group_key, last_seen_at DESC);
UPDATE alerts a SET is_novel = true WHERE a.id = (SELECT b.id FROM alerts b WHERE b.group_key = a.group_key ORDER BY b.first_seen_at, b.id LIMIT 1);

-- +goose Down
DROP INDEX IF EXISTS idx_alerts_group;
ALTER TABLE alerts DROP COLUMN is_novel;
ALTER TABLE alerts DROP COLUMN group_key;
