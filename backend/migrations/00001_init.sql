-- +goose Up
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  failed_logins INT NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE roles (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE permissions (
  id SERIAL PRIMARY KEY,
  code TEXT NOT NULL UNIQUE
);
CREATE TABLE user_roles (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id INT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, role_id)
);
CREATE TABLE role_permissions (
  role_id INT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id INT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  source_ip TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE install_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  max_uses INT NOT NULL DEFAULT 1,
  used_count INT NOT NULL DEFAULT 0,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked BOOLEAN NOT NULL DEFAULT false,
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_key TEXT NOT NULL UNIQUE,
  hostname TEXT NOT NULL DEFAULT '',
  primary_ip TEXT NOT NULL DEFAULT '',
  all_ips JSONB NOT NULL DEFAULT '[]',
  os_name TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  kernel_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  glibc_version TEXT NOT NULL DEFAULT '',
  cpu_cores INT NOT NULL DEFAULT 0,
  memory_mb BIGINT NOT NULL DEFAULT 0,
  agent_version TEXT NOT NULL DEFAULT '',
  falco_version TEXT NOT NULL DEFAULT '',
  driver_type TEXT NOT NULL DEFAULT '',
  driver_status TEXT NOT NULL DEFAULT 'unknown',
  event_source_status TEXT NOT NULL DEFAULT 'unknown',
  compat_level TEXT NOT NULL DEFAULT 'unknown',
  compat_reason TEXT NOT NULL DEFAULT '',
  rule_version TEXT NOT NULL DEFAULT '',
  health JSONB NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'offline',
  detection_status TEXT NOT NULL DEFAULT 'disabled',
  cert_serial TEXT,
  cert_expires_at TIMESTAMPTZ,
  revoked BOOLEAN NOT NULL DEFAULT false,
  last_seen_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_agents_last_seen ON agents(last_seen_at);

CREATE TABLE revoked_certs (
  serial TEXT PRIMARY KEY,
  agent_id UUID,
  reason TEXT NOT NULL DEFAULT '',
  revoked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agent_tags (
  id BIGSERIAL PRIMARY KEY,
  agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tag TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (agent_id, tag)
);
CREATE INDEX idx_agent_tags_tag ON agent_tags(tag);

CREATE TABLE rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  rule_key TEXT NOT NULL,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  false_positive_notes TEXT NOT NULL DEFAULT '',
  yaml_content TEXT NOT NULL,
  supported_os JSONB NOT NULL DEFAULT '[]',
  min_falco_version TEXT NOT NULL DEFAULT '',
  max_falco_version TEXT NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT true,
  builtin BOOLEAN NOT NULL DEFAULT false,
  version INT NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'draft',
  validation_result JSONB NOT NULL DEFAULT '{}',
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (rule_key)
);

CREATE TABLE rule_history (
  id BIGSERIAL PRIMARY KEY,
  rule_id UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  version INT NOT NULL,
  yaml_content TEXT NOT NULL,
  change_reason TEXT NOT NULL DEFAULT '',
  changed_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE rule_bundles (
  version TEXT PRIMARY KEY,
  manifest JSONB NOT NULL,
  signature TEXT NOT NULL,
  archive BYTEA NOT NULL,
  sha256 TEXT NOT NULL,
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE rule_deployments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  rule_version TEXT NOT NULL REFERENCES rule_bundles(version),
  previous_version TEXT,
  target_selector JSONB NOT NULL DEFAULT '{}',
  rollout_percent INT NOT NULL DEFAULT 0,
  stage TEXT NOT NULL DEFAULT 'test',
  status TEXT NOT NULL DEFAULT 'running',
  total_agents INT NOT NULL DEFAULT 0,
  success_agents INT NOT NULL DEFAULT 0,
  failed_agents INT NOT NULL DEFAULT 0,
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ
);

CREATE TABLE deployment_targets (
  deployment_id UUID NOT NULL REFERENCES rule_deployments(id) ON DELETE CASCADE,
  agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending',
  error TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_id, agent_id)
);

CREATE TABLE alerts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id TEXT NOT NULL UNIQUE,
  dedup_key TEXT NOT NULL,
  agent_id UUID NOT NULL REFERENCES agents(id),
  hostname TEXT NOT NULL DEFAULT '',
  rule_key TEXT NOT NULL,
  rule_name TEXT NOT NULL,
  rule_version TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  event_time TIMESTAMPTZ NOT NULL,
  first_seen_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  occurrence_count INT NOT NULL DEFAULT 1,
  process_name TEXT,
  parent_process TEXT,
  user_name TEXT,
  cmdline TEXT,
  remote_ip TEXT,
  remote_port INT,
  summary TEXT NOT NULL DEFAULT '',
  normalized JSONB NOT NULL DEFAULT '{}',
  last_sample JSONB,
  es_document_id TEXT,
  assigned_to UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alerts_event_time ON alerts(event_time DESC, id);
CREATE INDEX idx_alerts_agent ON alerts(agent_id);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_status ON alerts(status);
CREATE INDEX idx_alerts_rule_key ON alerts(rule_key);
CREATE INDEX idx_alerts_dedup ON alerts(dedup_key, last_seen_at DESC);

CREATE TABLE alert_events (
  event_id TEXT PRIMARY KEY,
  alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE alert_notes (
  id BIGSERIAL PRIMARY KEY,
  alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id),
  content TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE allowlist_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  rule_key TEXT,
  value JSONB NOT NULL,
  scope JSONB NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL,
  expires_at TIMESTAMPTZ,
  status TEXT NOT NULL DEFAULT 'pending',
  hit_count BIGINT NOT NULL DEFAULT 0,
  last_hit_at TIMESTAMPTZ,
  created_by UUID NOT NULL REFERENCES users(id),
  approved_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE notification_channels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  config JSONB NOT NULL,
  min_severity TEXT NOT NULL DEFAULT 'ERROR',
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agent_releases (
  version TEXT NOT NULL,
  arch TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  signature TEXT NOT NULL,
  binary_data BYTEA NOT NULL,
  rollout_tag TEXT,
  active BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (version, arch)
);

CREATE TABLE system_settings (
  key TEXT PRIMARY KEY,
  value JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL DEFAULT '',
  before_data JSONB,
  after_data JSONB,
  source_ip TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX idx_audit_resource ON audit_logs(resource_type, resource_id);

INSERT INTO roles(name, description) VALUES
 ('super_admin','系统管理员'),
 ('security_admin','资产、规则、白名单、告警管理'),
 ('security_operator','查看告警、确认和备注'),
 ('auditor','只读和审计查询');

INSERT INTO permissions(code) VALUES
 ('agent:read'),('agent:write'),('alert:read'),('alert:write'),('alert:export'),
 ('rule:read'),('rule:write'),('rule:deploy'),('allowlist:read'),('allowlist:write'),('allowlist:approve'),
 ('notification:read'),('notification:write'),('audit:read'),('report:read'),('user:demo-admin'),('system:demo-admin'),('sensitive:read');

INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.name='super_admin';
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.name='security_admin'
 AND p.code NOT IN ('user:demo-admin','system:demo-admin');
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.name='security_operator'
 AND p.code IN ('agent:read','alert:read','alert:write','rule:read','allowlist:read','report:read');
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.name='auditor'
 AND p.code IN ('agent:read','alert:read','rule:read','allowlist:read','notification:read','audit:read','report:read');

INSERT INTO system_settings(key, value) VALUES
 ('agent_status_thresholds', '{"online_seconds":120,"offline_seconds":600}'),
 ('dedup', '{"window_seconds":300,"critical_window_seconds":60,"critical_merge":true}'),
 ('retention', '{"alert_days":180,"raw_event_days":180}'),
 ('allowlist', '{"require_approval":true,"max_global_days":30}');

-- +goose Down
DROP TABLE IF EXISTS audit_logs, system_settings, agent_releases, notification_channels, allowlist_entries,
 alert_notes, alert_events, alerts, deployment_targets, rule_deployments, rule_bundles, rule_history, rules,
 agent_tags, revoked_certs, agents, install_tokens, sessions, role_permissions, user_roles, permissions, roles, users CASCADE;
