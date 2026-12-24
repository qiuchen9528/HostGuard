package allowlist

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/event"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

var Types = map[string]bool{"process": true, "parent_process": true, "cmdline": true, "file_path": true, "remote_ip": true, "user": true, "host": true, "script_sha256": true, "script_path": true}

type Scope struct {
	AgentIDs []string `json:"agent_ids,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Global   bool     `json:"global"`
}

type Entry struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Type       string     `json:"type"`
	RuleKey    *string    `json:"rule_key"`
	Value      []string   `json:"value"`
	Scope      Scope      `json:"scope"`
	Reason     string     `json:"reason"`
	ExpiresAt  *time.Time `json:"expires_at"`
	Status     string     `json:"status"`
	HitCount   int64      `json:"hit_count"`
	LastHitAt  *time.Time `json:"last_hit_at"`
	CreatedBy  *string    `json:"created_by"`
	ApprovedBy *string    `json:"approved_by"`
	CreatedAt  time.Time  `json:"created_at"`
}

type Service struct {
	DB    *pgxpool.Pool
	Audit *audit.Logger

	mu     sync.Mutex
	cache  []Entry
	loaded time.Time
	tagsMu sync.Mutex
}

const cols = `id::text,name,type,rule_key,value,scope,reason,expires_at,status,hit_count,last_hit_at,created_by::text,approved_by::text,created_at`

func scan(row interface{ Scan(...any) error }) (Entry, error) {
	var e Entry
	var v, sc []byte
	err := row.Scan(&e.ID, &e.Name, &e.Type, &e.RuleKey, &v, &sc, &e.Reason, &e.ExpiresAt, &e.Status, &e.HitCount, &e.LastHitAt, &e.CreatedBy, &e.ApprovedBy, &e.CreatedAt)
	if err == nil {
		_ = json.Unmarshal(v, &e.Value)
		_ = json.Unmarshal(sc, &e.Scope)
	}
	return e, err
}

func (s *Service) active(ctx context.Context) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.loaded) < 15*time.Second && s.cache != nil {
		return s.cache, nil
	}
	rows, err := s.DB.Query(ctx, `SELECT `+cols+` FROM allowlist_entries WHERE status='active' AND (expires_at IS NULL OR expires_at>now())`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	s.cache, s.loaded = out, time.Now()
	return out, rows.Err()
}

func (s *Service) Invalidate() { s.mu.Lock(); s.loaded = time.Time{}; s.mu.Unlock() }

func matchValue(patterns []string, v string) bool {
	if v == "" {
		return false
	}
	for _, p := range patterns {
		if p == v {
			return true
		}
		if globMatch(p, v) {
			return true
		}
	}
	return false
}

// globMatch treats '*' and '?' as wildcards over the full field value. path.Match
// deliberately does not let '*' cross '/', which made command lines and Docker
// overlay paths impossible to scope reliably with a single pattern.
func globMatch(pattern, value string) bool {
	var b strings.Builder
	b.WriteByte('^')
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(value)
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func Matches(e Entry, ev *event.Event, agentTags []string) bool {
	if e.RuleKey != nil && *e.RuleKey != "" && *e.RuleKey != ev.Rule.Key {
		return false
	}
	if !e.Scope.Global {
		in := false
		for _, a := range e.Scope.AgentIDs {
			if a == ev.AgentID {
				in = true
			}
		}
		for _, t := range e.Scope.Tags {
			for _, at := range agentTags {
				if t == at {
					in = true
				}
			}
		}
		if !in {
			return false
		}
	}
	switch e.Type {
	case "process":
		return matchValue(e.Value, str(ev.Process.Name)) || matchValue(e.Value, str(ev.Process.Exe))
	case "parent_process":
		return matchValue(e.Value, str(ev.Process.Parent))
	case "cmdline":
		return matchValue(e.Value, str(ev.Process.Cmdline))
	case "file_path":
		return matchValue(e.Value, str(ev.File.Path))
	case "remote_ip":
		return matchValue(e.Value, str(ev.Network.RemoteIP))
	case "user":
		return matchValue(e.Value, str(ev.User.Name))
	case "script_sha256":
		return ev.Script != nil && ev.Script.SHA256 != "" && matchValue(e.Value, ev.Script.SHA256)
	case "script_path":
		return ev.Script != nil && matchValue(e.Value, ev.Script.Path)
	case "host":
		return matchValue(e.Value, ev.Hostname) || matchValue(e.Value, ev.AgentID)
	}
	return false
}

func (s *Service) Match(ctx context.Context, ev *event.Event) (bool, error) {
	list, err := s.active(ctx)
	if err != nil || len(list) == 0 {
		return false, err
	}
	var tags []string
	rows, err := s.DB.Query(ctx, `SELECT tag FROM agent_tags WHERE agent_id=$1`, ev.AgentID)
	if err == nil {
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				tags = append(tags, t)
			}
		}
		rows.Close()
	}
	for _, e := range list {
		if Matches(e, ev, tags) {
			_, _ = s.DB.Exec(ctx, `UPDATE allowlist_entries SET hit_count=hit_count+1,last_hit_at=now() WHERE id=$1`, e.ID)
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	q := `SELECT ` + cols + ` FROM allowlist_entries WHERE ($1='' OR status=$1) ORDER BY created_at DESC LIMIT $2 OFFSET $3`
	rows, err := s.DB.Query(r.Context(), q, r.URL.Query().Get("status"), limit, offset)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Entry{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, e)
	}
	var total int
	_ = s.DB.QueryRow(r.Context(), `SELECT count(*) FROM allowlist_entries WHERE ($1='' OR status=$1)`, r.URL.Query().Get("status")).Scan(&total)
	httpx.JSON(w, 200, map[string]any{"items": items, "total": total})
}

type createReq struct {
	Name      string     `json:"name"`
	Type      string     `json:"type"`
	RuleKey   string     `json:"rule_key"`
	Value     []string   `json:"value"`
	Scope     Scope      `json:"scope"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Service) settings(ctx context.Context) (bool, int) {
	var raw []byte
	v := struct {
		RequireApproval bool `json:"require_approval"`
		MaxGlobalDays   int  `json:"max_global_days"`
	}{true, 30}
	if s.DB.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='allowlist'`).Scan(&raw) == nil {
		_ = json.Unmarshal(raw, &v)
	}
	return v.RequireApproval, v.MaxGlobalDays
}

func (s *Service) Create(w http.ResponseWriter, r *http.Request) {
	var req createReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || !Types[req.Type] || len(req.Value) == 0 || strings.TrimSpace(req.Reason) == "" {
		httpx.Fail(w, r, httpx.BadRequest("name, valid type, value and reason are required"))
		return
	}
	if !req.Scope.Global && len(req.Scope.AgentIDs) == 0 && len(req.Scope.Tags) == 0 {
		httpx.Fail(w, r, httpx.BadRequest("scope must specify agent_ids, tags or global"))
		return
	}
	for _, v := range req.Value {
		if v == "*" || v == "" {
			httpx.Fail(w, r, httpx.BadRequest("wildcard-only value not allowed"))
			return
		}
	}
	require, maxDays := s.settings(r.Context())
	if req.Scope.Global {
		limit := time.Now().Add(time.Duration(maxDays) * 24 * time.Hour)
		if req.ExpiresAt == nil || req.ExpiresAt.After(limit) {
			req.ExpiresAt = &limit
		}
	}
	status := "active"
	if require {
		status = "pending"
	}
	val, _ := json.Marshal(req.Value)
	sc, _ := json.Marshal(req.Scope)
	var rk *string
	if req.RuleKey != "" {
		rk = &req.RuleKey
	}
	var id string
	err := s.DB.QueryRow(r.Context(), `INSERT INTO allowlist_entries(name,type,rule_key,value,scope,reason,expires_at,status,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id::text`,
		req.Name, req.Type, rk, val, sc, req.Reason, req.ExpiresAt, status, auth.UserID(r.Context())).Scan(&id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "allowlist.create", ResourceType: "allowlist", ResourceID: id, After: req})
	s.Invalidate()
	httpx.JSON(w, 201, map[string]any{"id": id, "status": status})
}

func (s *Service) setStatus(w http.ResponseWriter, r *http.Request, from []string, to, action string) {
	id := chi.URLParam(r, "id")
	uid := auth.UserID(r.Context())
	var createdBy *string
	if err := s.DB.QueryRow(r.Context(), `SELECT created_by::text FROM allowlist_entries WHERE id=$1 AND status=ANY($2)`, id, from).Scan(&createdBy); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	selfApproved := to == "active" && createdBy != nil && *createdBy == uid
	if selfApproved && !isSuperAdmin(auth.FromContext(r.Context())) {
		httpx.Fail(w, r, httpx.NewError(403, "self_approval", "creator cannot approve own allowlist entry"))
		return
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE allowlist_entries SET status=$2, approved_by=CASE WHEN $2='active' THEN $3::uuid ELSE approved_by END, updated_at=now() WHERE id=$1`, id, to, uid); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	after := map[string]string{"status": to}
	if selfApproved {
		after["self_approved"] = "true"
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: action, ResourceType: "allowlist", ResourceID: id, After: after})
	s.Invalidate()
	httpx.JSON(w, 200, map[string]string{"id": id, "status": to})
}

func isSuperAdmin(u *auth.User) bool {
	if u == nil {
		return false
	}
	for _, r := range u.Roles {
		if r == "super_admin" {
			return true
		}
	}
	return false
}

func (s *Service) Approve(w http.ResponseWriter, r *http.Request) {
	s.setStatus(w, r, []string{"pending"}, "active", "allowlist.approve")
}
func (s *Service) Reject(w http.ResponseWriter, r *http.Request) {
	s.setStatus(w, r, []string{"pending"}, "rejected", "allowlist.reject")
}
func (s *Service) Disable(w http.ResponseWriter, r *http.Request) {
	s.setStatus(w, r, []string{"pending", "active"}, "disabled", "allowlist.disable")
}

func (s *Service) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var name, status string
	if err := s.DB.QueryRow(r.Context(), `SELECT name,status FROM allowlist_entries WHERE id=$1`, id).Scan(&name, &status); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if status != "disabled" && status != "rejected" {
		httpx.Fail(w, r, httpx.NewError(409, "not_deletable", "only disabled or rejected entries can be deleted; disable it first"))
		return
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM allowlist_entries WHERE id=$1 AND status IN ('disabled','rejected')`, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "allowlist.delete", ResourceType: "allowlist", ResourceID: id, Before: map[string]string{"name": name, "status": status}})
	s.Invalidate()
	httpx.JSON(w, 200, map[string]string{"id": id, "deleted": "true"})
}
