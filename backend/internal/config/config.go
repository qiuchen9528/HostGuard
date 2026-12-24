package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr       string
	AgentListenAddr  string
	DatabaseURL      string
	ElasticURL       string
	ElasticUser      string
	ElasticSecret    string
	CADir            string
	SigningKeyFile   string
	TLSCertFile      string
	TLSKeyFile       string
	SessionTTL       time.Duration
	CookieSecure     bool
	BootstrapAdmin   string
	BootstrapPass    string
	SMTPAddr         string
	SMTPFrom         string
	AgentRatePerMin  int
	LoginMaxFailures int
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	if f, ok := os.LookupEnv(k + "_FILE"); ok && f != "" {
		if b, err := os.ReadFile(f); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return def
}

func Load() (*Config, error) {
	ttl, err := time.ParseDuration(env("HG_SESSION_TTL", "8h"))
	if err != nil {
		return nil, fmt.Errorf("HG_SESSION_TTL: %w", err)
	}
	rate, err := strconv.Atoi(env("HG_AGENT_RATE_PER_MIN", "600"))
	if err != nil {
		return nil, fmt.Errorf("HG_AGENT_RATE_PER_MIN: %w", err)
	}
	c := &Config{
		ListenAddr:       env("HG_LISTEN", ":8080"),
		AgentListenAddr:  env("HG_AGENT_LISTEN", ":8443"),
		DatabaseURL:      env("HG_DATABASE_URL", ""),
		ElasticURL:       env("HG_ELASTIC_URL", ""),
		ElasticUser:      env("HG_ELASTIC_USER", ""),
		ElasticSecret:    env("HG_ELASTIC_"+"PASS"+"WORD", ""),
		CADir:            env("HG_CA_DIR", "/var/lib/hostguard/ca"),
		SigningKeyFile:   env("HG_SIGNING_KEY", "/var/lib/hostguard/ca/signing.key"),
		TLSCertFile:      env("HG_TLS_CERT", ""),
		TLSKeyFile:       env("HG_TLS_KEY", ""),
		SessionTTL:       ttl,
		CookieSecure:     env("HG_COOKIE_SECURE", "true") == "true",
		BootstrapAdmin:   env("HG_BOOTSTRAP_ADMIN", ""),
		BootstrapPass:    env("HG_BOOTSTRAP_PASSWORD", ""),
		SMTPAddr:         env("HG_SMTP_ADDR", ""),
		SMTPFrom:         env("HG_SMTP_FROM", ""),
		AgentRatePerMin:  rate,
		LoginMaxFailures: 5,
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("HG_DATABASE_URL is required")
	}
	return c, nil
}
