package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/httpx"
	"github.com/hostguard/hostguard/backend/internal/pki"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const CertValidity = 90 * 24 * time.Hour

type Service struct {
	DB    *pgxpool.Pool
	CA    *pki.CA
	Audit *audit.Logger
}

type ctxKey int

const agentKey ctxKey = 1

func AgentID(ctx context.Context) string { s, _ := ctx.Value(agentKey).(string); return s }

func HashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func (s *Service) Thresholds(ctx context.Context) Thresholds {
	th := Thresholds{Online: 2 * time.Minute, Offline: 10 * time.Minute}
	var raw []byte
	if err := s.DB.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='agent_status_thresholds'`).Scan(&raw); err == nil {
		var v struct{ OnlineSeconds, OfflineSeconds int }
		if json.Unmarshal(raw, &v) == nil && v.OnlineSeconds > 0 && v.OfflineSeconds > v.OnlineSeconds {
			th = Thresholds{time.Duration(v.OnlineSeconds) * time.Second, time.Duration(v.OfflineSeconds) * time.Second}
		}
	}
	return th
}

// ---- install tokens (demo-admin) ----

func (s *Service) CreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Description string `json:"description"`
		MaxUses     int    `json:"max_uses"`
		TTLHours    int    `json:"ttl_hours"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.MaxUses <= 0 || req.MaxUses > 1000 {
		req.MaxUses = 1
	}
	if req.TTLHours <= 0 || req.TTLHours > 168 {
		req.TTLHours = 24
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	tok := "hgi_" + hex.EncodeToString(b)
	var id string
	exp := time.Now().Add(time.Duration(req.TTLHours) * time.Hour)
	if err := s.DB.QueryRow(r.Context(), `INSERT INTO install_tokens(token_hash,description,max_uses,expires_at,created_by) VALUES($1,$2,$3,$4,$5) RETURNING id::text`,
		HashToken(tok), req.Description, req.MaxUses, exp, auth.UserID(r.Context())).Scan(&id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "install_token.create", ResourceType: "install_token", ResourceID: id,
		After: map[string]any{"description": req.Description, "max_uses": req.MaxUses, "expires_at": exp}})
	httpx.JSON(w, 201, map[string]any{"id": id, "token": tok, "expires_at": exp, "max_uses": req.MaxUses})
}

func (s *Service) ListTokens(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.Query(r.Context(), `SELECT id::text,description,max_uses,used_count,expires_at,revoked,created_at FROM install_tokens ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, d string
		var mu, uc int
		var exp, ca time.Time
		var rv bool
		if err := rows.Scan(&id, &d, &mu, &uc, &exp, &rv, &ca); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, map[string]any{"id": id, "description": d, "max_uses": mu, "used_count": uc, "expires_at": exp, "revoked": rv, "created_at": ca})
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Service) RevokeToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ct, err := s.DB.Exec(r.Context(), `UPDATE install_tokens SET revoked=true WHERE id=$1`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "install_token.revoke", ResourceType: "install_token", ResourceID: id})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

// ---- agent API ----

type Inventory struct {
	Hostname      string   `json:"hostname"`
	PrimaryIP     string   `json:"primary_ip"`
	AllIPs        []string `json:"all_ips"`
	OSName        string   `json:"os_name"`
	OSVersion     string   `json:"os_version"`
	KernelVersion string   `json:"kernel_version"`
	Arch          string   `json:"arch"`
	GlibcVersion  string   `json:"glibc_version"`
	CPUCores      int      `json:"cpu_cores"`
	MemoryMB      int64    `json:"memory_mb"`
	AgentVersion  string   `json:"agent_version"`
}

type RegisterReq struct {
	Token     string    `json:"install_token"`
	AgentKey  string    `json:"agent_key"`
	CSR       string    `json:"csr"`
	Inventory Inventory `json:"inventory"`
}

func (s *Service) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.AgentKey) < 16 || len(req.AgentKey) > 64 || req.CSR == "" || req.Token == "" {
		httpx.Fail(w, r, httpx.BadRequest("install_token, agent_key and csr are required"))
		return
	}
	ctx := r.Context()
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	ct, err := tx.Exec(ctx, `UPDATE install_tokens SET used_count=used_count+1 WHERE token_hash=$1 AND NOT revoked AND expires_at>now() AND used_count<max_uses`, HashToken(req.Token))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.NewError(401, "invalid_install_token", "install token invalid, expired, revoked or exhausted"))
		return
	}
	var exRevoked bool
	var exSerial *string
	err = tx.QueryRow(ctx, `SELECT revoked, cert_serial FROM agents WHERE agent_key=$1 FOR UPDATE`, req.AgentKey).Scan(&exRevoked, &exSerial)
	if err == nil && exRevoked {
		httpx.Fail(w, r, httpx.NewError(403, "agent_revoked", "agent is revoked; an administrator must reactivate it"))
		return
	}
	if err == nil && exSerial != nil && *exSerial != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO revoked_certs(serial,reason) VALUES($1,'re_register') ON CONFLICT DO NOTHING`, *exSerial); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	inv := req.Inventory
	ips, _ := json.Marshal(inv.AllIPs)
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO agents(agent_key,hostname,primary_ip,all_ips,os_name,os_version,kernel_version,arch,glibc_version,cpu_cores,memory_mb,agent_version,last_seen_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
		ON CONFLICT (agent_key) DO UPDATE SET hostname=EXCLUDED.hostname, updated_at=now()
		RETURNING id::text`, req.AgentKey, inv.Hostname, inv.PrimaryIP, ips, inv.OSName, inv.OSVersion, inv.KernelVersion, inv.Arch,
		inv.GlibcVersion, inv.CPUCores, inv.MemoryMB, inv.AgentVersion).Scan(&id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	cert, serial, exp, err := s.CA.SignAgentCSR([]byte(req.CSR), id, CertValidity)
	if err != nil {
		httpx.Fail(w, r, httpx.BadRequest(err.Error()))
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE agents SET cert_serial=$2, cert_expires_at=$3 WHERE id=$1`, id, serial, exp); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{Action: "agent.register", ResourceType: "agent", ResourceID: id, After: map[string]any{"hostname": inv.Hostname, "cert_serial": serial}})
	httpx.JSON(w, 201, map[string]any{"agent_id": id, "certificate": string(cert), "ca_certificate": string(s.CA.CertPEM), "cert_expires_at": exp})
}

// MTLSMiddleware authenticates agents by client certificate (CN=agent id) and checks revocation.
func (s *Service) MTLSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			httpx.Fail(w, r, httpx.NewError(401, "client_cert_required", "verified client certificate required"))
			return
		}
		c := r.TLS.VerifiedChains[0][0]
		if !hasClientAuth(c) {
			httpx.Fail(w, r, httpx.ErrUnauthorized)
			return
		}
		id, serial := c.Subject.CommonName, c.SerialNumber.Text(16)
		var revoked bool
		var cur *string
		err := s.DB.QueryRow(r.Context(), `SELECT revoked, cert_serial FROM agents WHERE id=$1`, id).Scan(&revoked, &cur)
		if err != nil || revoked {
			httpx.Fail(w, r, httpx.NewError(401, "agent_revoked", "agent unknown or revoked"))
			return
		}
		var n int
		_ = s.DB.QueryRow(r.Context(), `SELECT count(*) FROM revoked_certs WHERE serial=$1`, serial).Scan(&n)
		if n > 0 {
			httpx.Fail(w, r, httpx.NewError(401, "cert_revoked", "certificate revoked"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentKey, id)))
	})
}

func hasClientAuth(c *x509.Certificate) bool {
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

type HeartbeatReq struct {
	Inventory Inventory `json:"inventory"`
	Health    Health    `json:"health"`
	AgentTime time.Time `json:"agent_time"`
}

func (s *Service) Heartbeat(w http.ResponseWriter, r *http.Request) {
	var req HeartbeatReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	id := AgentID(r.Context())
	now := time.Now()
	if !req.AgentTime.IsZero() {
		req.Health.ClockSkewSeconds = int64(req.AgentTime.Sub(now).Seconds())
	}
	st, det := ComputeStatus(&now, now, req.Health, s.Thresholds(r.Context()))
	hb, _ := json.Marshal(req.Health)
	inv := req.Inventory
	ips, _ := json.Marshal(inv.AllIPs)
	var certExp *time.Time
	err := s.DB.QueryRow(r.Context(), `UPDATE agents SET hostname=$2, primary_ip=$3, all_ips=$4, os_name=$5, os_version=$6, kernel_version=$7, arch=$8,
		glibc_version=$9, cpu_cores=$10, memory_mb=$11, agent_version=$12, falco_version=$13, driver_type=$14, driver_status=$15,
		event_source_status=$16, compat_level=$17, compat_reason=$18, rule_version=$19, health=$20, status=$21, detection_status=$22,
		last_seen_at=now(), updated_at=now() WHERE id=$1 RETURNING cert_expires_at`,
		id, inv.Hostname, inv.PrimaryIP, ips, inv.OSName, inv.OSVersion, inv.KernelVersion, inv.Arch, inv.GlibcVersion, inv.CPUCores, inv.MemoryMB,
		inv.AgentVersion, req.Health.FalcoVersion, req.Health.DriverType, nz(req.Health.DriverStatus), nz(req.Health.EventSource),
		nz(req.Health.CompatLevel), req.Health.CompatReason, req.Health.RuleVersion, hb, st, det).Scan(&certExp)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	renew := certExp != nil && time.Until(*certExp) < 30*24*time.Hour
	var want string
	_ = s.DB.QueryRow(r.Context(), `SELECT d.rule_version FROM deployment_targets t JOIN rule_deployments d ON d.id=t.deployment_id
		WHERE t.agent_id=$1 AND d.status IN ('running','completed') ORDER BY d.created_at DESC LIMIT 1`, id).Scan(&want)
	httpx.JSON(w, 200, map[string]any{"status": st, "detection_status": det, "server_time": now.UTC(), "renew_certificate": renew, "rule_version": want})
}

func nz(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// RenewCert rotates an agent certificate using the current valid mTLS identity.
func (s *Service) RenewCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CSR string `json:"csr"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	id := AgentID(r.Context())
	cert, serial, exp, err := s.CA.SignAgentCSR([]byte(req.CSR), id, CertValidity)
	if err != nil {
		httpx.Fail(w, r, httpx.BadRequest(err.Error()))
		return
	}
	var old *string
	_ = s.DB.QueryRow(r.Context(), `SELECT cert_serial FROM agents WHERE id=$1`, id).Scan(&old)
	if _, err := s.DB.Exec(r.Context(), `UPDATE agents SET cert_serial=$2, cert_expires_at=$3 WHERE id=$1`, id, serial, exp); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if old != nil {
		_, _ = s.DB.Exec(r.Context(), `INSERT INTO revoked_certs(serial,agent_id,reason) VALUES($1,$2,'rotated') ON CONFLICT DO NOTHING`, *old, id)
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{Action: "agent.cert_rotate", ResourceType: "agent", ResourceID: id, After: map[string]any{"cert_serial": serial}})
	httpx.JSON(w, 200, map[string]any{"certificate": string(cert), "cert_expires_at": exp})
}

// ---- demo-admin: hosts ----

type Host struct {
	ID                string          `json:"id"`
	Hostname          string          `json:"hostname"`
	PrimaryIP         string          `json:"primary_ip"`
	AllIPs            json.RawMessage `json:"all_ips"`
	OSName            string          `json:"os_name"`
	OSVersion         string          `json:"os_version"`
	KernelVersion     string          `json:"kernel_version"`
	Arch              string          `json:"architecture"`
	GlibcVersion      string          `json:"glibc_version"`
	CPUCores          int             `json:"cpu_cores"`
	MemoryMB          int64           `json:"memory_mb"`
	AgentVersion      string          `json:"agent_version"`
	FalcoVersion      string          `json:"falco_version"`
	DriverType        string          `json:"driver_type"`
	DriverStatus      string          `json:"driver_status"`
	EventSourceStatus string          `json:"event_source_status"`
	CompatLevel       string          `json:"compat_level"`
	CompatReason      string          `json:"compat_reason"`
	RuleVersion       string          `json:"rule_version"`
	Health            json.RawMessage `json:"health"`
	Status            string          `json:"status"`
	DetectionStatus   string          `json:"detection_status"`
	Revoked           bool            `json:"revoked"`
	CertExpiresAt     *time.Time      `json:"cert_expires_at"`
	LastSeenAt        *time.Time      `json:"last_seen_at"`
	Tags              []string        `json:"tags"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

const hostCols = `a.id::text,a.hostname,a.primary_ip,a.all_ips,a.os_name,a.os_version,a.kernel_version,a.arch,a.glibc_version,a.cpu_cores,a.memory_mb,
 a.agent_version,a.falco_version,a.driver_type,a.driver_status,a.event_source_status,a.compat_level,a.compat_reason,a.rule_version,a.health,
 a.status,a.detection_status,a.revoked,a.cert_expires_at,a.last_seen_at,a.created_at,a.updated_at,
 COALESCE((SELECT array_agg(tag ORDER BY tag) FROM agent_tags t WHERE t.agent_id=a.id),'{}')`

func scanHost(row pgx.Row, th Thresholds) (*Host, error) {
	h := &Host{}
	err := row.Scan(&h.ID, &h.Hostname, &h.PrimaryIP, &h.AllIPs, &h.OSName, &h.OSVersion, &h.KernelVersion, &h.Arch, &h.GlibcVersion,
		&h.CPUCores, &h.MemoryMB, &h.AgentVersion, &h.FalcoVersion, &h.DriverType, &h.DriverStatus, &h.EventSourceStatus, &h.CompatLevel,
		&h.CompatReason, &h.RuleVersion, &h.Health, &h.Status, &h.DetectionStatus, &h.Revoked, &h.CertExpiresAt, &h.LastSeenAt,
		&h.CreatedAt, &h.UpdatedAt, &h.Tags)
	if err != nil {
		return nil, err
	}
	var hl Health
	_ = json.Unmarshal(h.Health, &hl)
	h.Status, h.DetectionStatus = ComputeStatus(h.LastSeenAt, time.Now(), hl, th)
	return h, nil
}

func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	q := r.URL.Query()
	th := s.Thresholds(r.Context())
	rows, err := s.DB.Query(r.Context(), `SELECT `+hostCols+` FROM agents a
		WHERE ($1='' OR a.hostname ILIKE '%'||$1||'%' OR a.primary_ip ILIKE '%'||$1||'%')
		AND ($2='' OR a.os_name=$2) AND ($3='' OR a.kernel_version=$3) AND ($4='' OR a.falco_version=$4)
		AND ($5='' OR EXISTS (SELECT 1 FROM agent_tags t WHERE t.agent_id=a.id AND t.tag=$5))
		ORDER BY a.hostname`, q.Get("q"), q.Get("os"), q.Get("kernel"), q.Get("falco_version"), q.Get("tag"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	want := q.Get("status")
	wantDet := q.Get("detection_status")
	wantAV := q.Get("agent_version")
	all := []*Host{}
	for rows.Next() {
		h, err := scanHost(rows, th)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if (want == "" || h.Status == want) && (wantDet == "" || h.DetectionStatus == wantDet) && (wantAV == "" || h.AgentVersion == wantAV) {
			all = append(all, h)
		}
	}
	if err := rows.Err(); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	total := len(all)
	end := min(offset+limit, total)
	if offset > total {
		offset = total
	}
	httpx.JSON(w, 200, map[string]any{"items": all[offset:end], "total": total, "limit": limit, "offset": offset})
}

func (s *Service) Get(w http.ResponseWriter, r *http.Request) {
	h, err := scanHost(s.DB.QueryRow(r.Context(), `SELECT `+hostCols+` FROM agents a WHERE a.id=$1`, chi.URLParam(r, "id")), s.Thresholds(r.Context()))
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, h)
}

func (s *Service) SetTags(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tags []string `json:"tags"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	var before []string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(tag),'{}') FROM agent_tags WHERE agent_id=$1`, id).Scan(&before); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM agent_tags WHERE agent_id=$1`, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	clean := []string{}
	for _, t := range req.Tags {
		t = strings.TrimSpace(t)
		if t == "" || len(t) > 64 {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agent_tags(agent_id,tag) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, t); err != nil {
			httpx.Fail(w, r, httpx.BadRequest("invalid agent id"))
			return
		}
		clean = append(clean, t)
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: auth.UserID(ctx), Action: "agent.set_tags", ResourceType: "agent", ResourceID: id, Before: before, After: clean})
	httpx.JSON(w, 200, map[string]any{"tags": clean})
}

func (s *Service) Revoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var serial *string
	err := s.DB.QueryRow(r.Context(), `UPDATE agents SET revoked=true, updated_at=now() WHERE id=$1 RETURNING cert_serial`, id).Scan(&serial)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if serial != nil {
		_, _ = s.DB.Exec(r.Context(), `INSERT INTO revoked_certs(serial,agent_id,reason) VALUES($1,$2,'admin_revoke') ON CONFLICT DO NOTHING`, *serial, id)
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "agent.revoke", ResourceType: "agent", ResourceID: id})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

// Reactivate clears the revoked flag so the host may re-enroll with a fresh install token.
// The previous certificate stays in revoked_certs, so the old identity cannot be reused.
func (s *Service) Reactivate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ct, err := s.DB.Exec(r.Context(), `UPDATE agents SET revoked=false, updated_at=now() WHERE id=$1 AND revoked`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "agent.reactivate", ResourceType: "agent", ResourceID: id})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}
