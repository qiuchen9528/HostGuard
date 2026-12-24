-- +goose Up
ALTER TABLE users ADD CONSTRAINT users_email_required CHECK (btrim(email) <> '');
ALTER TABLE users ADD CONSTRAINT users_phone_required CHECK (btrim(phone) <> '');

-- +goose Down
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_phone_required;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_required;
