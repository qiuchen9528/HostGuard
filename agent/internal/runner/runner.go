package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/hostguard/hostguard/agent/internal/forensics"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hostguard/hostguard/agent/internal/client"
	"github.com/hostguard/hostguard/agent/internal/config"
	"github.com/hostguard/hostguard/agent/internal/falco"
	"github.com/hostguard/hostguard/agent/internal/identity"
	"github.com/hostguard/hostguard/agent/internal/inventory"
	"github.com/hostguard/hostguard/agent/internal/normalize"
	"github.com/hostguard/hostguard/agent/internal/rulesync"
	"github.com/hostguard/hostguard/agent/internal/spool"
)

type Runner struct {
	Cfg     config.Config
	Version string
	Log     *slog.Logger
	API     *client.Client
	Spool   *spool.Spool

	mu          sync.Mutex
	status      falco.Status
	ruleVersion string
	ruleError   string
	signKey     ed25519.PublicKey
	uploadFails atomic.Int64
	lastEvent   atomic.Value
	wakeOnce    sync.Once
	wakeCh      chan struct{}
}

func (r *Runner) wake() chan struct{} {
	r.wakeOnce.Do(func() { r.wakeCh = make(chan struct{}, 1) })
	return r.wakeCh
}

func New(cfg config.Config, version string, log *slog.Logger) (*Runner, error) {
	for _, d := range []string{cfg.Agent.StateDir, filepath.Join(cfg.Agent.StateDir, "state"), filepath.Dir(cfg.Spool.Path), filepath.Dir(cfg.Security.ClientCertificate)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	sp, err := spool.Open(cfg.Spool.Path, cfg.Spool.MaxSizeMB)
	if err != nil {
		return nil, err
	}
	api := &client.Client{Endpoint: cfg.Server.Endpoint, CAFile: cfg.Server.CAFile, CertFile: cfg.Security.ClientCertificate,
		KeyFile: cfg.Security.ClientKey, Verify: cfg.Security.TLSVerify, Connect: cfg.Server.ConnectTimeout, Timeout: cfg.Server.RequestTimeout}
	api.Reload()
	return &Runner{Cfg: cfg, Version: version, Log: log, API: api, Spool: sp}, nil
}

func (r *Runner) path(n string) string { return filepath.Join(r.Cfg.Agent.StateDir, n) }

func (r *Runner) Registered() bool {
	_, e1 := os.Stat(r.Cfg.Security.ClientCertificate)
	_, e2 := os.Stat(r.Cfg.Security.ClientKey)
	return e1 == nil && e2 == nil
}

func (r *Runner) Register(ctx context.Context) error {
	tok, err := os.ReadFile(r.Cfg.Agent.InstallTokenFile)
	if err != nil {
		return errors.New("install token not found: " + r.Cfg.Agent.InstallTokenFile)
	}
	key, err := identity.LoadOrCreateKey(r.Cfg.Agent.StateDir)
	if err != nil {
		return err
	}
	pk, err := identity.LoadOrCreatePrivateKey(r.Cfg.Security.ClientKey)
	if err != nil {
		return err
	}
	csr, err := identity.CSR(pk, key)
	if err != nil {
		return err
	}
	var out struct {
		AgentID       string `json:"agent_id"`
		Certificate   string `json:"certificate"`
		CACertificate string `json:"ca_certificate"`
	}
	in := map[string]any{"install_token": strings.TrimSpace(string(tok)), "agent_key": key, "csr": csr,
		"inventory": inventory.Collect(r.Version)}
	if err := r.API.Do(ctx, "POST", "/register", in, &out); err != nil {
		return err
	}
	if out.CACertificate != "" {
		cur, _ := os.ReadFile(r.Cfg.Server.CAFile)
		if !strings.Contains(string(cur), strings.TrimSpace(out.CACertificate)) {
			merged := strings.TrimRight(string(cur), "\n")
			if merged != "" {
				merged += "\n"
			}
			merged += strings.TrimSpace(out.CACertificate) + "\n"
			if err := identity.WriteAtomic(r.Cfg.Server.CAFile, []byte(merged), 0o644); err != nil {
				return err
			}
		}
	}
	if err := identity.WriteAtomic(r.Cfg.Security.ClientCertificate, []byte(out.Certificate), 0o600); err != nil {
		return err
	}
	_ = identity.WriteAtomic(r.path("state/agent_uuid"), []byte(out.AgentID), 0o600)
	_ = os.Remove(r.Cfg.Agent.InstallTokenFile)
	r.API.Reload()
	r.Log.Info("registered", "agent_id", out.AgentID)
	return nil
}

func backoff(n int) time.Duration {
	if n > 8 {
		n = 8
	}
	d := time.Second << n
	return d/2 + time.Duration(rand.Int63n(int64(d/2)+1))
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (r *Runner) Run(ctx context.Context) error {
	for i := 0; !r.Registered(); i++ {
		if err := r.Register(ctx); err != nil {
			r.Log.Error("register failed", "err", err)
			if !sleep(ctx, backoff(i)) {
				return ctx.Err()
			}
		}
	}
	if b, err := os.ReadFile(r.path("state/rule_version")); err == nil {
		r.ruleVersion = strings.TrimSpace(string(b))
	}
	if r.Cfg.Falco.ManageInstallation {
		if changed, err := falco.EnsureDropIn(falco.DropInPath, r.Cfg.Falco.RulesDir, r.Cfg.Falco.EventsFile); err != nil {
			r.Log.Error("falco drop-in failed", "err", err)
		} else if changed {
			if err := falco.Restart(ctx, r.Cfg.Falco.Service); err != nil {
				r.Log.Error("falco restart failed", "err", err)
			}
		}
	}
	r.probe(ctx)
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){r.readLoop, r.uploadLoop, r.heartbeatLoop, r.configLoop, r.maintLoop, r.baselineLoop, r.taskLoop} {
		wg.Add(1)
		go func(f func(context.Context)) { defer wg.Done(); f(ctx) }(f)
	}
	wg.Wait()
	return nil
}

func (r *Runner) probe(ctx context.Context) {
	st := falco.Probe(ctx, r.Cfg.Falco.Service, inventory.Collect(r.Version).KernelVersion)
	r.mu.Lock()
	r.status = st
	r.mu.Unlock()
}

func (r *Runner) readLoop(ctx context.Context) {
	offFile := r.path("state/falco_offset")
	var off int64
	if b, err := os.ReadFile(offFile); err == nil {
		off, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	last := time.Now()
	_ = falco.Tail(ctx, r.Cfg.Falco.EventsFile, off, func(line []byte, o int64) {
		if ev, err := falco.Parse(line); err == nil && ev.Rule != "" {
			r.mu.Lock()
			fv, rv := r.status.Version, r.ruleVersion
			r.mu.Unlock()
			m := normalize.Event(ev, "", fv, rv, line)
			normalize.AttachScript(m)
			b, _ := json.Marshal(m)
			if err := r.Spool.Put(ctx, m["event_id"].(string), normalize.Rank(ev.Priority), b); err != nil {
				r.Log.Warn("spool put", "err", err)
			}
			r.lastEvent.Store(time.Now().UTC())
		}
		if time.Since(last) > 2*time.Second {
			_ = identity.WriteAtomic(offFile, []byte(strconv.FormatInt(o, 10)), 0o600)
			last = time.Now()
		}
	})
}

func (r *Runner) uploadLoop(ctx context.Context) {
	fails := 0
	for {
		items, err := r.Spool.Next(ctx, r.Cfg.Agent.BatchSize)
		if err == nil && len(items) > 0 {
			evs := make([]json.RawMessage, len(items))
			for i, it := range items {
				evs[i] = it.Data
			}
			err = r.API.Do(ctx, "POST", "/events/batch", map[string]any{"events": evs}, nil)
			var ae *client.APIError
			if err == nil || (errors.As(err, &ae) && ae.Status == 400) {
				if err != nil {
					r.Log.Warn("batch rejected, dropping", "err", err)
				}
				_ = r.Spool.Ack(ctx, items)
				fails = 0
				if len(items) == r.Cfg.Agent.BatchSize {
					continue
				}
			} else {
				r.uploadFails.Add(1)
				r.Log.Warn("upload failed", "err", err)
				if !sleep(ctx, backoff(fails)) {
					return
				}
				fails++
				continue
			}
		}
		if !sleep(ctx, r.Cfg.Agent.FlushInterval) {
			return
		}
	}
}

func (r *Runner) health(ctx context.Context) map[string]any {
	r.mu.Lock()
	st, rv, re := r.status, r.ruleVersion, r.ruleError
	r.mu.Unlock()
	cnt, bytes := r.Spool.Stats(ctx)
	h := map[string]any{"falco_service": st.Service, "falco_version": st.Version, "driver_type": st.DriverType,
		"driver_status": st.DriverStatus, "event_source_status": st.EventSource, "rules_loaded": re == "" && rv != "",
		"rule_version": rv, "rule_error": re, "compat_level": st.CompatLevel, "compat_reason": st.CompatReason,
		"local_spool_size": bytes, "pending_event_count": cnt, "dropped_event_count": r.Spool.Dropped(), "upload_failure_count": r.uploadFails.Load()}
	if t, ok := r.lastEvent.Load().(time.Time); ok {
		h["last_event_time"] = t.UTC().Format(time.RFC3339)
	}
	return h
}

func (r *Runner) heartbeat(ctx context.Context) {
	r.probe(ctx)
	var out struct {
		ServerTime       time.Time `json:"server_time"`
		RenewCertificate bool      `json:"renew_certificate"`
		RuleVersion      string    `json:"rule_version"`
	}
	if err := r.API.Do(ctx, "POST", "/heartbeat", map[string]any{"inventory": inventory.Collect(r.Version),
		"health": r.health(ctx), "agent_time": time.Now().UTC()}, &out); err != nil {
		r.Log.Warn("heartbeat failed", "err", err)
		return
	}
	r.mu.Lock()
	cur := r.ruleVersion
	r.mu.Unlock()
	if out.RuleVersion != "" && out.RuleVersion != cur {
		select {
		case r.wake() <- struct{}{}:
		default:
		}
	}
	if out.RenewCertificate {
		if err := r.renew(ctx); err != nil {
			r.Log.Error("cert renew failed", "err", err)
		}
	}
}

func (r *Runner) renew(ctx context.Context) error {
	key, err := identity.LoadOrCreateKey(r.Cfg.Agent.StateDir)
	if err != nil {
		return err
	}
	pk, err := identity.LoadOrCreatePrivateKey(r.Cfg.Security.ClientKey)
	if err != nil {
		return err
	}
	csr, err := identity.CSR(pk, key)
	if err != nil {
		return err
	}
	var out struct {
		Certificate string `json:"certificate"`
	}
	if err := r.API.Do(ctx, "POST", "/renew", map[string]any{"csr": csr}, &out); err != nil {
		return err
	}
	if err := identity.WriteAtomic(r.Cfg.Security.ClientCertificate, []byte(out.Certificate), 0o600); err != nil {
		return err
	}
	r.API.Reload()
	return nil
}

func (r *Runner) heartbeatLoop(ctx context.Context) {
	for {
		r.heartbeat(ctx)
		if !sleep(ctx, r.Cfg.Agent.HeartbeatInterval) {
			return
		}
	}
}

func (r *Runner) configLoop(ctx context.Context) {
	for {
		if err := r.syncRules(ctx); err != nil {
			r.Log.Warn("rule sync", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake():
		case <-time.After(r.Cfg.Agent.ConfigInterval):
		}
	}
}

func (r *Runner) ensureSignKey(ctx context.Context) error {
	if r.signKey != nil {
		return nil
	}
	var c struct {
		Key string `json:"signing_public_key"`
	}
	if err := r.API.Do(ctx, "GET", "/config", nil, &c); err != nil {
		return err
	}
	k, err := base64.StdEncoding.DecodeString(c.Key)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return errors.New("invalid signing key from server")
	}
	r.signKey = k
	return nil
}

func (r *Runner) syncRules(ctx context.Context) error {
	if err := r.ensureSignKey(ctx); err != nil {
		return err
	}
	var offer rulesync.Offer
	if err := r.API.Do(ctx, "GET", "/rules/manifest", nil, &offer); err != nil {
		var ae *client.APIError
		if errors.As(err, &ae) && ae.Status == 404 {
			return nil
		}
		return err
	}
	if offer.Version == "" || offer.Version == r.ruleVersion {
		return nil
	}
	report := func(e error) error {
		st, msg := "success", ""
		if e != nil {
			st, msg = "failed", e.Error()
		}
		_ = r.API.Do(ctx, "POST", "/status", map[string]any{"deployment_id": offer.DeploymentID,
			"rule_version": offer.Version, "status": st, "error": msg}, nil)
		r.mu.Lock()
		r.ruleError = msg
		if e == nil {
			r.ruleVersion = offer.Version
		}
		r.mu.Unlock()
		return e
	}
	m, err := rulesync.Verify(offer, r.signKey)
	if err != nil {
		return report(err)
	}
	var archive []byte
	if err := r.API.Do(ctx, "GET", "/rules/download/"+offer.Version, nil, &archive); err != nil {
		return report(err)
	}
	if err := rulesync.CheckSHA(archive, m.SHA256); err != nil {
		return report(err)
	}
	files, err := rulesync.Extract(archive)
	if err != nil {
		return report(err)
	}
	inst := rulesync.Installer{RulesDir: r.Cfg.Falco.RulesDir, BackupDir: r.path("backups/rules"),
		Validate: falco.ValidateRules,
		Restart:  func(c context.Context) error { return falco.Restart(c, r.Cfg.Falco.Service) }}
	if err := inst.Install(ctx, files); err != nil {
		return report(err)
	}
	_ = identity.WriteAtomic(r.path("state/rule_version"), []byte(offer.Version), 0o600)
	r.Log.Info("rules updated", "version", offer.Version)
	return report(nil)
}

func (r *Runner) maintLoop(ctx context.Context) {
	for sleep(ctx, time.Hour) {
		if n, err := r.Spool.Purge(ctx, time.Duration(r.Cfg.Spool.RetentionHours)*time.Hour); err == nil && n > 0 {
			r.Log.Warn("spool purged expired events", "count", n)
		}
	}
}

func (r *Runner) uploadBaseline(ctx context.Context) error {
	return r.API.Do(ctx, "POST", "/baseline", map[string]any{"items": forensics.Baseline()}, nil)
}

func (r *Runner) baselineLoop(ctx context.Context) {
	if !sleep(ctx, 2*time.Minute) {
		return
	}
	for {
		if err := r.uploadBaseline(ctx); err != nil {
			r.Log.Warn("baseline upload", "err", err)
		}
		if !sleep(ctx, 6*time.Hour) {
			return
		}
	}
}

func (r *Runner) taskLoop(ctx context.Context) {
	for {
		if !sleep(ctx, 30*time.Second) {
			return
		}
		var out struct {
			Tasks []struct {
				ID        string          `json:"id"`
				Type      string          `json:"task_type"`
				Params    json.RawMessage `json:"params"`
				AgentID   string          `json:"agent_id"`
				ExpiresAt int64           `json:"expires_at"`
				Signature string          `json:"signature"`
			} `json:"tasks"`
		}
		if err := r.API.Do(ctx, "GET", "/tasks", nil, &out); err != nil {
			continue
		}
		for _, t := range out.Tasks {
			res, errS := map[string]any(nil), ""
			if err := r.verifyTask(ctx, t.ID, t.AgentID, t.Type, t.Params, t.ExpiresAt, t.Signature); err != nil {
				r.Log.Warn("task rejected", "id", t.ID, "err", err)
				_ = r.API.Do(ctx, "POST", "/tasks/"+t.ID+"/result", map[string]any{"result": nil, "error": "rejected: " + err.Error()}, nil)
				continue
			}
			switch t.Type {
			case "collect":
				res = forensics.Collect(t.Params)
			case "hash_file":
				var p struct {
					Path string `json:"path"`
				}
				_ = json.Unmarshal(t.Params, &p)
				h, n, err := forensics.HashFile(p.Path)
				res = map[string]any{"path": p.Path, "sha256": h, "size": n}
				if err != nil {
					errS = err.Error()
				}
			case "baseline":
				if err := r.uploadBaseline(ctx); err != nil {
					errS = err.Error()
				}
				res = map[string]any{"uploaded": errS == ""}
			default:
				errS = "unsupported task"
			}
			if err := r.API.Do(ctx, "POST", "/tasks/"+t.ID+"/result", map[string]any{"result": res, "error": errS}, nil); err != nil {
				r.Log.Warn("task result", "id", t.ID, "err", err)
			}
		}
	}
}
