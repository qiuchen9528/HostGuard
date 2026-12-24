package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Server struct {
	Endpoint       string        `yaml:"endpoint"`
	ConnectTimeout time.Duration `yaml:"connect_timeout"`
	RequestTimeout time.Duration `yaml:"request_timeout"`
	CAFile         string        `yaml:"ca_file"`
}

type Agent struct {
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	ConfigInterval    time.Duration `yaml:"config_interval"`
	BatchSize         int           `yaml:"batch_size"`
	FlushInterval     time.Duration `yaml:"flush_interval"`
	StateDir          string        `yaml:"state_dir"`
	InstallTokenFile  string        `yaml:"install_token_file"`
}

type Spool struct {
	Type           string `yaml:"type"`
	Path           string `yaml:"path"`
	MaxSizeMB      int    `yaml:"max_size_mb"`
	RetentionHours int    `yaml:"retention_hours"`
}

type Falco struct {
	ManageInstallation bool   `yaml:"manage_installation"`
	PreferredDriver    string `yaml:"preferred_driver"`
	RulesDir           string `yaml:"rules_dir"`
	JSONOutput         bool   `yaml:"json_output"`
	EventsFile         string `yaml:"events_file"`
	Service            string `yaml:"service"`
}

type Security struct {
	TLSVerify         bool   `yaml:"tls_verify"`
	ClientCertificate string `yaml:"client_certificate"`
	ClientKey         string `yaml:"client_key"`
}

type Config struct {
	Server   Server   `yaml:"server"`
	Agent    Agent    `yaml:"agent"`
	Spool    Spool    `yaml:"spool"`
	Falco    Falco    `yaml:"falco"`
	Security Security `yaml:"security"`
}

func Default() Config {
	return Config{
		Server: Server{ConnectTimeout: 10 * time.Second, RequestTimeout: 30 * time.Second, CAFile: "/etc/hostguard/certs/ca.crt"},
		Agent: Agent{HeartbeatInterval: 60 * time.Second, ConfigInterval: 5 * time.Minute, BatchSize: 200, FlushInterval: 3 * time.Second,
			StateDir: "/var/lib/hostguard", InstallTokenFile: "/etc/hostguard/install-token"},
		Spool: Spool{Type: "sqlite", Path: "/var/lib/hostguard/spool/events.db", MaxSizeMB: 500, RetentionHours: 168},
		Falco: Falco{ManageInstallation: true, PreferredDriver: "auto", RulesDir: "/etc/falco/rules.d", JSONOutput: true,
			EventsFile: "/var/log/falco/events.json", Service: "falco"},
		Security: Security{TLSVerify: true, ClientCertificate: "/etc/hostguard/certs/agent.crt", ClientKey: "/etc/hostguard/certs/agent.key"},
	}
}

func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.Server.Endpoint == "" {
		return fmt.Errorf("server.endpoint required")
	}
	if c.Agent.BatchSize <= 0 || c.Agent.BatchSize > 500 {
		return fmt.Errorf("agent.batch_size must be 1-500")
	}
	if c.Agent.HeartbeatInterval < 5*time.Second {
		return fmt.Errorf("agent.heartbeat_interval too small")
	}
	if c.Spool.MaxSizeMB <= 0 {
		return fmt.Errorf("spool.max_size_mb must be > 0")
	}
	return nil
}
