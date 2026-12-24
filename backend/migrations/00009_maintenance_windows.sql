-- +goose Up
CREATE TABLE maintenance_windows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    created_by UUID,
    cancelled_at TIMESTAMPTZ,
    suppressed_count BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at)
);
CREATE INDEX idx_maint_agent_time ON maintenance_windows (agent_id, starts_at, ends_at) WHERE cancelled_at IS NULL;

INSERT INTO permissions(code) VALUES ('maintenance:read'), ('maintenance:write') ON CONFLICT DO NOTHING;
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 WHERE r.name IN ('super_admin','security_admin') AND p.code IN ('maintenance:read','maintenance:write') ON CONFLICT DO NOTHING;
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 WHERE r.name IN ('security_operator','auditor') AND p.code='maintenance:read' ON CONFLICT DO NOTHING;

INSERT INTO system_settings (key, value) VALUES ('maintenance', '{"max_minutes":240}'::jsonb) ON CONFLICT (key) DO NOTHING;

-- +goose Down
DROP TABLE IF EXISTS maintenance_windows;
DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE code IN ('maintenance:read','maintenance:write'));
DELETE FROM permissions WHERE code IN ('maintenance:read','maintenance:write');
DELETE FROM system_settings WHERE key = 'maintenance';
