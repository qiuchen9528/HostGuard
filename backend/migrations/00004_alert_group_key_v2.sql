-- +goose Up
DROP INDEX IF EXISTS idx_alerts_group;
ALTER TABLE alerts DROP COLUMN group_key;
ALTER TABLE alerts ADD COLUMN group_key TEXT GENERATED ALWAYS AS (md5(rule_key || '|' || coalesce(process_name,'') || '|' || coalesce(parent_process,'') || '|' ||
  regexp_replace(regexp_replace(regexp_replace(coalesce(cmdline,''), '\.[A-Za-z0-9_]{6,}', '.*', 'g'), '[0-9a-fA-F-]{8,}', '#', 'g'), '[0-9]+', '#', 'g'))) STORED;
CREATE INDEX idx_alerts_group ON alerts(group_key, last_seen_at DESC);
UPDATE alerts SET is_novel = false;
UPDATE alerts a SET is_novel = true WHERE a.id = (SELECT b.id FROM alerts b WHERE b.group_key = a.group_key ORDER BY b.first_seen_at, b.id LIMIT 1);

-- +goose Down
SELECT 1;
