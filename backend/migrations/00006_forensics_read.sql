-- +goose Up
INSERT INTO permissions(code) VALUES ('forensics:read') ON CONFLICT DO NOTHING;
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 WHERE r.name IN ('super_admin','security_admin') AND p.code='forensics:read' ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE code='forensics:read');
DELETE FROM permissions WHERE code='forensics:read';
