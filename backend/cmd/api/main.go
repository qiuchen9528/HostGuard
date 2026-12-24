package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/hostguard/hostguard/backend/internal/agent"
	"github.com/hostguard/hostguard/backend/internal/alert"
	"github.com/hostguard/hostguard/backend/internal/allowlist"
	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/config"
	"github.com/hostguard/hostguard/backend/internal/db"
	"github.com/hostguard/hostguard/backend/internal/es"
	"github.com/hostguard/hostguard/backend/internal/event"
	"github.com/hostguard/hostguard/backend/internal/httpx"
	"github.com/hostguard/hostguard/backend/internal/hunt"
	"github.com/hostguard/hostguard/backend/internal/notify"
	"github.com/hostguard/hostguard/backend/internal/pki"
	"github.com/hostguard/hostguard/backend/internal/report"
	"github.com/hostguard/hostguard/backend/internal/rule"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

type nopIndexer struct{}

func (nopIndexer) Index(context.Context, []event.Event) error { return nil }

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := db.Migrate(cfg.DatabaseURL); err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	ca, err := pki.LoadOrCreate(cfg.CADir, cfg.SigningKeyFile)
	if err != nil {
		return err
	}
	au := &audit.Logger{DB: pool}
	authS := &auth.Service{DB: pool, Audit: au, TTL: cfg.SessionTTL, Secure: cfg.CookieSecure, MaxFailures: cfg.LoginMaxFailures}
	if cfg.BootstrapAdmin != "" {
		if err := authS.EnsureBootstrapAdmin(ctx, cfg.BootstrapAdmin, cfg.BootstrapPass); err != nil {
			return err
		}
	}
	var idx event.Indexer = nopIndexer{}
	var esc *es.Client
	if cfg.ElasticURL != "" {
		esc = es.New(cfg.ElasticURL, cfg.ElasticUser, cfg.ElasticSecret)
		if err := esc.Setup(ctx, 180); err != nil {
			log.Warn("es setup failed", "err", err)
		}
		idx = esc
	}
	agS := &agent.Service{DB: pool, CA: ca, Audit: au}
	allowS := &allowlist.Service{DB: pool, Audit: au}
	notS := &notify.Service{DB: pool, Audit: au, Log: log, SMTPAddr: cfg.SMTPAddr, SMTPFrom: cfg.SMTPFrom}
	notS.StartFeishu(ctx)
	evS := &event.Service{DB: pool, ES: idx, Allow: allowS, Notify: notS, AgentID: agent.AgentID, Now: time.Now}
	maintS := &event.Maintenance{DB: pool, Audit: au}
	evS.Maint = maintS
	ruleS := &rule.Service{DB: pool, Audit: au, Signer: ca, AgentID: func(r *http.Request) string { return agent.AgentID(r.Context()) }}
	alertS := &alert.Service{DB: pool, Audit: au}
	repS := &report.Service{DB: pool}
	huntS := &hunt.Service{DB: pool, Audit: au, Sign: ca.Sign}
	iocM := &hunt.Matcher{}
	evS.TagIOC = func(ctx context.Context, id string, e *event.Event) {
		f := hunt.Fields{}
		if e.Network.RemoteIP != nil {
			f.RemoteIP = *e.Network.RemoteIP
		}
		if e.Process.Cmdline != nil {
			f.Cmdline = *e.Process.Cmdline
		}
		if e.Process.Exe != nil {
			f.Exe = *e.Process.Exe
		}
		if e.File.Path != nil {
			f.FilePath = *e.File.Path
		}
		huntS.Tag(ctx, iocM, id, f)
	}

	m := chi.NewRouter()
	m.Use(httpx.RequestIDMiddleware, httpx.LogMiddleware(log, "api"))
	m.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := pool.Ping(r.Context()); err != nil {
			log.Error("healthz db ping failed", "err", err)
			httpx.Fail(w, r, httpx.NewError(503, "db_unavailable", "database unavailable"))
			return
		}
		httpx.JSON(w, 200, map[string]string{"status": "ok"})
	})
	m.Handle("/metrics", httpx.MetricsAuth(os.Getenv("HG_METRICS_TOKEN"), http.HandlerFunc(httpx.M.Handler)))
	m.Route("/api/v1", func(r chi.Router) {
		r.Get("/auth/captcha", authS.Captcha)
		r.Post("/auth/login", authS.Login)
		r.Group(func(r chi.Router) {
			r.Use(authS.Middleware)
			r.Post("/auth/logout", authS.Logout)
			r.Get("/auth/me", authS.Me)
			r.Post("/auth/password", authS.ChangePassword)
			r.Get("/auth/sessions", authS.ListSessions)
			r.Delete("/auth/sessions/{id}", authS.RevokeSession)
			r.Post("/auth/sessions/revoke-others", authS.RevokeOtherSessions)
			r.Get("/auth/profile", authS.GetProfile)
			r.Put("/auth/profile", authS.UpdateProfile)
			r.Get("/auth/mfa", authS.MFAStatus)
			r.Post("/auth/mfa/setup", authS.MFASetup)
			r.Post("/auth/mfa/enable", authS.MFAEnable)
			r.Post("/auth/mfa/disable", authS.MFADisable)
			p := func(perm string) chi.Router { return r.With(auth.Require(perm)) }
			p("report:read").Get("/dashboard/overview", repS.Overview)
			p("report:read").Get("/reports/alerts", repS.Alerts)
			p("agent:read").Get("/risk/hosts", repS.RiskHosts)
			p("agent:read").Get("/risk/hosts/{id}", repS.RiskHost)
			p("alert:read").Get("/incidents", huntS.Incidents)
			p("alert:read").Get("/incidents/{id}", huntS.Incident)
			p("agent:read").Get("/agents/{id}/baseline", huntS.Baseline)
			p("agent:write").Post("/agents/{id}/baseline/rebase", huntS.Rebase)
			p("ioc:read").Get("/iocs", huntS.ListIOCs)
			p("ioc:write").Post("/iocs", huntS.CreateIOCs(iocM))
			p("ioc:write").Patch("/iocs/{id}", huntS.SetIOC(iocM))
			p("ioc:write").Delete("/iocs/{id}", huntS.SetIOC(iocM))
			p("ioc:write").Post("/iocs/retro", huntS.Retro(iocM))
			p("forensics:run").Post("/forensics/tasks", huntS.CreateTask)
			p("forensics:read").Get("/forensics/tasks", huntS.ListTasks)
			p("forensics:read").Get("/forensics/tasks/{id}", huntS.GetTask)
			p("agent:read").Get("/agents", agS.List)
			p("agent:read").Get("/agents/{id}", agS.Get)
			p("agent:write").Post("/agents/{id}/tags", agS.SetTags)
			p("agent:write").Post("/agents/{id}/revoke", agS.Revoke)
			p("agent:write").Post("/agents/{id}/reactivate", agS.Reactivate)
			p("agent:write").Get("/install-tokens", agS.ListTokens)
			p("agent:write").Post("/install-tokens", agS.CreateToken)
			p("agent:write").Delete("/install-tokens/{id}", agS.RevokeToken)
			p("alert:read").Get("/alerts", alertS.List)
			p("alert:export").Get("/alerts/export", alertS.Export)
			p("alert:read").Get("/alerts/groups", alertS.Groups)
			p("alert:write").Patch("/alerts/groups/{key}/status", alertS.UpdateGroupStatus)
			p("alert:read").Get("/alerts/{id}", alertS.Get)
			p("alert:write").Patch("/alerts/{id}/status", alertS.UpdateStatus)
			p("alert:write").Post("/alerts/{id}/notes", alertS.AddNote)
			p("rule:read").Get("/rules", ruleS.List)
			p("rule:read").Get("/rules/{id}", ruleS.Get)
			p("rule:write").Post("/rules", ruleS.Create)
			p("rule:write").Put("/rules/{id}", ruleS.Update)
			p("rule:read").Post("/rules/validate", ruleS.ValidateHandler)
			p("rule:read").Get("/rules/bundles", ruleS.ListBundles)
			p("rule:deploy").Post("/rules/bundles", ruleS.CreateBundle)
			p("rule:read").Get("/rules/deployments", ruleS.ListDeployments)
			p("rule:deploy").Post("/rules/deployments", ruleS.Deploy)
			p("rule:deploy").Post("/rules/deployments/{id}/rollback", ruleS.Rollback)
			p("allowlist:read").Get("/allowlists", allowS.List)
			p("allowlist:write").Post("/allowlists", allowS.Create)
			p("allowlist:approve").Post("/allowlists/{id}/approve", allowS.Approve)
			p("allowlist:approve").Post("/allowlists/{id}/reject", allowS.Reject)
			p("allowlist:write").Post("/allowlists/{id}/disable", allowS.Disable)
			p("allowlist:write").Delete("/allowlists/{id}", allowS.Delete)
			p("user:demo-admin").Get("/settings/security", authS.GetSecuritySettings)
			p("user:demo-admin").Put("/settings/security", authS.UpdateSecuritySettings)
			p("user:demo-admin").Get("/users", authS.ListUsers)
			p("user:demo-admin").Post("/users", authS.CreateUser)
			p("user:demo-admin").Put("/users/{id}", authS.UpdateUser)
			p("user:demo-admin").Post("/users/{id}/status", authS.SetUserStatus)
			p("user:demo-admin").Post("/users/{id}/password", authS.ResetUserPassword)
			p("user:demo-admin").Post("/users/{id}/unlock", authS.UnlockUser)
			p("user:demo-admin").Post("/users/{id}/mfa-reset", authS.ResetUserMFA)
			p("user:demo-admin").Post("/users/{id}/revoke-sessions", authS.RevokeUserSessions)
			p("user:demo-admin").Delete("/users/{id}", authS.DeleteUser)
			p("user:demo-admin").Get("/roles", authS.ListRoles)
			p("user:demo-admin").Post("/roles", authS.CreateRole)
			p("user:demo-admin").Put("/roles/{id}", authS.UpdateRole)
			p("user:demo-admin").Delete("/roles/{id}", authS.DeleteRole)
			p("user:demo-admin").Get("/permissions", authS.ListPermissions)
			p("notification:read").Get("/notifications", notS.List)
			p("notification:write").Post("/notifications", notS.Create)
			p("notification:write").Put("/notifications/{id}", notS.Update)
			p("notification:write").Post("/notifications/{id}/enabled", notS.SetEnabled)
			p("notification:write").Post("/notifications/{id}/test", notS.Test)
			p("notification:write").Delete("/notifications/{id}", notS.Delete)
			p("audit:read").Get("/audit-logs", au.List)
			p("maintenance:read").Get("/maintenance-windows", maintS.List)
			p("maintenance:write").Post("/maintenance-windows", maintS.Create)
			p("maintenance:write").Post("/maintenance-windows/{id}/cancel", maintS.Cancel)
		})
	})

	agentR := chi.NewRouter()
	agentR.Use(httpx.RequestIDMiddleware, httpx.LogMiddleware(log, "agent-api"))
	agentR.With(httpx.RateLimit(cfg.AgentRatePerMin/60+5)).Post("/api/v1/agent/register", agS.Register)
	agentR.Group(func(r chi.Router) {
		r.Use(agS.MTLSMiddleware)
		r.Post("/api/v1/agent/heartbeat", agS.Heartbeat)
		r.Post("/api/v1/agent/renew", agS.RenewCert)
		r.Get("/api/v1/agent/config", func(w http.ResponseWriter, r *http.Request) {
			httpx.JSON(w, 200, map[string]any{"heartbeat_interval_seconds": 30, "batch_size": 200, "flush_interval_seconds": 5, "rule_check_interval_seconds": 60,
				"signing_public_key": base64.StdEncoding.EncodeToString(ca.PublicSignKey())})
		})
		r.Get("/api/v1/agent/rules/manifest", ruleS.AgentManifest)
		r.Get("/api/v1/agent/rules/download/{version}", ruleS.AgentDownload)
		r.Post("/api/v1/agent/status", ruleS.AgentStatus)
		r.Post("/api/v1/agent/events/batch", evS.Batch)
		r.Post("/api/v1/agent/baseline", huntS.Upload(agent.AgentID))
		r.Get("/api/v1/agent/tasks", huntS.AgentPoll(agent.AgentID))
		r.Post("/api/v1/agent/tasks/{id}/result", huntS.AgentResult(agent.AgentID))
		r.Get("/api/v1/agent/update/manifest", func(w http.ResponseWriter, r *http.Request) {
			var ver, sum, sig string
			err := pool.QueryRow(r.Context(), `SELECT version,sha256,signature FROM agent_releases WHERE active AND arch=$1 ORDER BY created_at DESC LIMIT 1`, r.URL.Query().Get("arch")).Scan(&ver, &sum, &sig)
			if err != nil {
				httpx.JSON(w, 200, map[string]any{"version": nil})
				return
			}
			httpx.JSON(w, 200, map[string]any{"version": ver, "sha256": sum, "signature": sig})
		})
	})

	api := &http.Server{Addr: cfg.ListenAddr, Handler: m, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- api.ListenAndServe() }()
	var agSrv *http.Server
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		agSrv = &http.Server{Addr: cfg.AgentListenAddr, Handler: agentR, ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, ClientCAs: ca.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}}
		go func() { errc <- agSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile) }()
	} else {
		log.Warn("agent TLS listener disabled: HG_TLS_CERT/HG_TLS_KEY not set")
	}
	log.Info("started", "api", cfg.ListenAddr, "agent", cfg.AgentListenAddr)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sc, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = api.Shutdown(sc)
	if agSrv != nil {
		_ = agSrv.Shutdown(sc)
	}
	return nil
}
