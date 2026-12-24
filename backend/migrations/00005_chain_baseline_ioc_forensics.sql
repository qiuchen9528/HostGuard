-- +goose Up
CREATE INDEX IF NOT EXISTS idx_alerts_agent_time ON alerts(agent_id, event_time);

CREATE TABLE agent_baselines (
  id BIGSERIAL PRIMARY KEY,
  agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  taken_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  items JSONB NOT NULL,
  is_reference BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX idx_baselines_agent ON agent_baselines(agent_id, taken_at DESC);

CREATE TABLE iocs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  ioc_type TEXT NOT NULL CHECK (ioc_type IN ('ip','domain','sha256','path','cmdline')),
  value TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'HIGH',
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (ioc_type, value)
);
ALTER TABLE alerts ADD COLUMN ioc_hits JSONB NOT NULL DEFAULT '[]';

CREATE TABLE agent_tasks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  alert_id UUID REFERENCES alerts(id) ON DELETE SET NULL,
  task_type TEXT NOT NULL,
  params JSONB NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  result JSONB,
  error TEXT NOT NULL DEFAULT '',
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);
CREATE INDEX idx_tasks_agent ON agent_tasks(agent_id, status, created_at);

INSERT INTO permissions(code) VALUES ('ioc:read'),('ioc:write'),('forensics:run') ON CONFLICT DO NOTHING;
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 WHERE r.name IN ('super_admin','security_admin') AND p.code IN ('ioc:read','ioc:write','forensics:run') ON CONFLICT DO NOTHING;
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 WHERE r.name IN ('security_operator','auditor') AND p.code='ioc:read' ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE code IN ('ioc:read','ioc:write','forensics:run'));
DELETE FROM permissions WHERE code IN ('ioc:read','ioc:write','forensics:run');
DROP TABLE IF EXISTS agent_tasks, iocs, agent_baselines;
ALTER TABLE alerts DROP COLUMN IF EXISTS ioc_hits;
DROP INDEX IF EXISTS idx_alerts_agent_time;
