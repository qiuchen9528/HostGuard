package hunt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

func auditEntry(action, typ, id string, after any) audit.Entry {
	return audit.Entry{Action: action, ResourceType: typ, ResourceID: id, After: after}
}

type IOC struct {
	ID          string    `json:"id"`
	Type        string    `json:"ioc_type"`
	Value       string    `json:"value"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	Hits        int64     `json:"hits"`
}

type Hit struct {
	ID    string `json:"ioc_id"`
	Type  string `json:"ioc_type"`
	Value string `json:"value"`
	Field string `json:"field"`
}

var validType = map[string]bool{"ip": true, "domain": true, "sha256": true, "path": true, "cmdline": true}

// Matcher caches enabled IOCs for event-time matching.
type Matcher struct {
	mu   sync.RWMutex
	list []IOC
	at   time.Time
}

func (s *Service) iocs(ctx context.Context, m *Matcher) []IOC {
	m.mu.RLock()
	fresh := time.Since(m.at) < 30*time.Second
	l := m.list
	m.mu.RUnlock()
	if fresh {
		return l
	}
	rows, err := s.DB.Query(ctx, `SELECT id::text, ioc_type, value, severity FROM iocs WHERE enabled`)
	if err != nil {
		return l
	}
	defer rows.Close()
	l = nil
	for rows.Next() {
		var i IOC
		if rows.Scan(&i.ID, &i.Type, &i.Value, &i.Severity) == nil {
			l = append(l, i)
		}
	}
	m.mu.Lock()
	m.list, m.at = l, time.Now()
	m.mu.Unlock()
	return l
}

// Fields are the observable values of one alert.
type Fields struct {
	RemoteIP, Cmdline, Exe, FilePath, SHA256 string
}

func Match(list []IOC, f Fields) []Hit {
	var hits []Hit
	add := func(i IOC, field string) { hits = append(hits, Hit{i.ID, i.Type, i.Value, field}) }
	lc := strings.ToLower(f.Cmdline)
	for _, i := range list {
		v := strings.ToLower(i.Value)
		switch i.Type {
		case "ip":
			if f.RemoteIP == i.Value {
				add(i, "remote_ip")
			} else if strings.Contains(" "+lc+" ", v) && strings.Contains(lc, v) {
				add(i, "cmdline")
			}
		case "domain":
			if strings.Contains(lc, v) {
				add(i, "cmdline")
			}
		case "sha256":
			if f.SHA256 != "" && strings.EqualFold(f.SHA256, i.Value) {
				add(i, "sha256")
			}
		case "path":
			if f.Exe == i.Value || f.FilePath == i.Value {
				add(i, "path")
			}
		case "cmdline":
			if v != "" && strings.Contains(lc, v) {
				add(i, "cmdline")
			}
		}
	}
	return hits
}

func sevMax(a, b string) string {
	if sevRank[b] > sevRank[a] {
		return b
	}
	return a
}

// Tag matches an alert against IOCs and, on hit, records the hits and escalates severity.
func (s *Service) Tag(ctx context.Context, m *Matcher, alertID string, f Fields) {
	list := s.iocs(ctx, m)
	if len(list) == 0 {
		return
	}
	hits := Match(list, f)
	if len(hits) == 0 {
		return
	}
	sev := ""
	for _, h := range hits {
		for _, i := range list {
			if i.ID == h.ID {
				sev = sevMax(sev, i.Severity)
			}
		}
	}
	raw, _ := json.Marshal(hits)
	_, _ = s.DB.Exec(ctx, `UPDATE alerts SET ioc_hits=$2,
		severity = CASE WHEN array_position(ARRAY['INFO','LOW','MEDIUM','HIGH','CRITICAL'], $3) > array_position(ARRAY['INFO','LOW','MEDIUM','HIGH','CRITICAL'], severity) THEN $3 ELSE severity END
		WHERE id=$1`, alertID, raw, sev)
}

func (s *Service) ListIOCs(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	q := r.URL.Query().Get("q")
	typ := r.URL.Query().Get("ioc_type")
	var total int64
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM iocs WHERE ($1='' OR value ILIKE '%'||$1||'%' OR description ILIKE '%'||$1||'%') AND ($2='' OR ioc_type=$2)`, q, typ).Scan(&total); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	rows, err := s.DB.Query(r.Context(), `SELECT i.id::text, i.ioc_type, i.value, i.description, i.severity, i.enabled, i.created_at,
		(SELECT count(*) FROM alerts a WHERE a.ioc_hits @> jsonb_build_array(jsonb_build_object('ioc_id', i.id::text)))
		FROM iocs i WHERE ($1='' OR value ILIKE '%'||$1||'%' OR description ILIKE '%'||$1||'%') AND ($2='' OR ioc_type=$2)
		ORDER BY created_at DESC LIMIT $3 OFFSET $4`, q, typ, limit, offset)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []IOC{}
	for rows.Next() {
		var i IOC
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Description, &i.Severity, &i.Enabled, &i.CreatedAt, &i.Hits); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, i)
	}
	httpx.JSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Service) CreateIOCs(m *Matcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Items []IOC `json:"items"`
		}
		if err := httpx.Decode(r, &req); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if len(req.Items) == 0 || len(req.Items) > 5000 {
			httpx.Fail(w, r, httpx.BadRequest("items must contain 1-5000 entries"))
			return
		}
		n := 0
		for _, i := range req.Items {
			i.Value = strings.TrimSpace(i.Value)
			if !validType[i.Type] || i.Value == "" {
				httpx.Fail(w, r, httpx.BadRequest("invalid ioc: "+i.Type+" "+i.Value))
				return
			}
			if sevRank[i.Severity] == 0 {
				i.Severity = "HIGH"
			}
			ct, err := s.DB.Exec(r.Context(), `INSERT INTO iocs(ioc_type,value,description,severity,created_by) VALUES($1,$2,$3,$4,nullif($5,'')::uuid)
				ON CONFLICT (ioc_type,value) DO UPDATE SET description=EXCLUDED.description, severity=EXCLUDED.severity, enabled=true`,
				i.Type, i.Value, i.Description, i.Severity, auth.UserID(r.Context()))
			if err != nil {
				httpx.Fail(w, r, err)
				return
			}
			n += int(ct.RowsAffected())
		}
		m.mu.Lock()
		m.at = time.Time{}
		m.mu.Unlock()
		e := auditEntry("ioc.create", "ioc", "", map[string]int{"count": n})
		e.UserID = auth.UserID(r.Context())
		_ = s.Audit.Record(r.Context(), r, e)
		httpx.JSON(w, 200, map[string]int{"saved": n})
	}
}

func (s *Service) SetIOC(m *Matcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var err error
		if r.Method == http.MethodDelete {
			_, err = s.DB.Exec(r.Context(), `DELETE FROM iocs WHERE id=$1`, id)
		} else {
			var req struct {
				Enabled bool `json:"enabled"`
			}
			if err = httpx.Decode(r, &req); err == nil {
				_, err = s.DB.Exec(r.Context(), `UPDATE iocs SET enabled=$2 WHERE id=$1`, id, req.Enabled)
			}
		}
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		m.mu.Lock()
		m.at = time.Time{}
		m.mu.Unlock()
		e := auditEntry("ioc."+strings.ToLower(r.Method), "ioc", id, nil)
		e.UserID = auth.UserID(r.Context())
		_ = s.Audit.Record(r.Context(), r, e)
		httpx.JSON(w, 200, map[string]string{"status": "ok"})
	}
}

// Retro re-scans recent alerts against current IOCs (retro-hunt).
func (s *Service) Retro(m *Matcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.at = time.Time{}
		m.mu.Unlock()
		rows, err := s.DB.Query(r.Context(), `SELECT id::text, coalesce(remote_ip,''), coalesce(cmdline,''), coalesce(normalized->'process'->>'exe',''),
			coalesce(normalized->'file'->>'path','') FROM alerts WHERE event_time > now() - interval '30 days' LIMIT 50000`)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		type row struct {
			id string
			f  Fields
		}
		var all []row
		for rows.Next() {
			var x row
			if rows.Scan(&x.id, &x.f.RemoteIP, &x.f.Cmdline, &x.f.Exe, &x.f.FilePath) == nil {
				all = append(all, x)
			}
		}
		rows.Close()
		list := s.iocs(r.Context(), m)
		hit := 0
		for _, x := range all {
			if len(Match(list, x.f)) > 0 {
				s.Tag(r.Context(), m, x.id, x.f)
				hit++
			}
		}
		httpx.JSON(w, 200, map[string]int{"scanned": len(all), "matched": hit})
	}
}

// ---- forensics tasks ----

var taskTypes = map[string]bool{"collect": true, "hash_file": true, "baseline": true}

type Task struct {
	ID         string          `json:"id"`
	AgentID    string          `json:"agent_id"`
	AlertID    *string         `json:"alert_id"`
	Type       string          `json:"task_type"`
	Params     json.RawMessage `json:"params"`
	Status     string          `json:"status"`
	Result     json.RawMessage `json:"result"`
	Error      string          `json:"error"`
	CreatedAt  time.Time       `json:"created_at"`
	FinishedAt *time.Time      `json:"finished_at"`
}

const taskCols = `id::text, agent_id::text, alert_id::text, task_type, params, status, result, error, created_at, finished_at`

func scanTask(row pgx.Row) (Task, error) {
	var t Task
	err := row.Scan(&t.ID, &t.AgentID, &t.AlertID, &t.Type, &t.Params, &t.Status, &t.Result, &t.Error, &t.CreatedAt, &t.FinishedAt)
	return t, err
}

func (s *Service) CreateTask(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID string          `json:"agent_id"`
		AlertID string          `json:"alert_id"`
		Type    string          `json:"task_type"`
		Params  json.RawMessage `json:"params"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.Type == "" {
		req.Type = "collect"
	}
	if !taskTypes[req.Type] {
		httpx.Fail(w, r, httpx.BadRequest("unsupported task_type"))
		return
	}
	if len(req.Params) == 0 {
		req.Params = json.RawMessage(`{}`)
	}
	if req.AgentID == "" && req.AlertID != "" {
		_ = s.DB.QueryRow(r.Context(), `SELECT agent_id::text FROM alerts WHERE id=$1`, req.AlertID).Scan(&req.AgentID)
	}
	if req.AgentID == "" {
		httpx.Fail(w, r, httpx.BadRequest("agent_id required"))
		return
	}
	uid := auth.UserID(r.Context())
	t, err := scanTask(s.DB.QueryRow(r.Context(), `INSERT INTO agent_tasks(agent_id,alert_id,task_type,params,created_by)
		VALUES($1,nullif($2,'')::uuid,$3,$4,nullif($5,'')::uuid) RETURNING `+taskCols, req.AgentID, req.AlertID, req.Type, req.Params, uid))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	e := auditEntry("forensics.create", "agent", req.AgentID, map[string]any{"task_id": t.ID, "type": req.Type, "alert_id": req.AlertID})
	e.UserID = uid
	_ = s.Audit.Record(r.Context(), r, e)
	httpx.JSON(w, 200, t)
}

func (s *Service) ListTasks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rows, err := s.DB.Query(r.Context(), `SELECT `+taskCols+` FROM agent_tasks WHERE ($1='' OR agent_id::text=$1) AND ($2='' OR alert_id::text=$2)
		ORDER BY created_at DESC LIMIT 50`, q.Get("agent_id"), q.Get("alert_id"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, t)
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

func (s *Service) GetTask(w http.ResponseWriter, r *http.Request) {
	t, err := scanTask(s.DB.QueryRow(r.Context(), `SELECT `+taskCols+` FROM agent_tasks WHERE id=$1`, chi.URLParam(r, "id")))
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Fail(w, r, httpx.NewError(404, "not_found", "task not found"))
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, t)
}

// AgentPoll hands pending tasks to the agent (mTLS) and marks them running; stale running tasks expire.
func (s *Service) AgentPoll(agentID func(context.Context) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := agentID(r.Context())
		_, _ = s.DB.Exec(r.Context(), `UPDATE agent_tasks SET status='failed', error='timeout', finished_at=now()
			WHERE agent_id=$1 AND status='running' AND started_at < now() - interval '15 minutes'`, id)
		rows, err := s.DB.Query(r.Context(), `UPDATE agent_tasks SET status='running', started_at=now() WHERE id IN
			(SELECT id FROM agent_tasks WHERE agent_id=$1 AND status='pending' ORDER BY created_at LIMIT 5 FOR UPDATE SKIP LOCKED)
			RETURNING id::text, task_type, params`, id)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		defer rows.Close()
		type out struct {
			ID        string          `json:"id"`
			Type      string          `json:"task_type"`
			Params    json.RawMessage `json:"params"`
			AgentID   string          `json:"agent_id"`
			ExpiresAt int64           `json:"expires_at"`
			Signature string          `json:"signature"`
		}
		items := []out{}
		exp := time.Now().Add(10 * time.Minute).Unix()
		for rows.Next() {
			var o out
			if rows.Scan(&o.ID, &o.Type, &o.Params) == nil {
				o.AgentID, o.ExpiresAt = id, exp
				if s.Sign != nil {
					o.Signature = base64.StdEncoding.EncodeToString(s.Sign(TaskSigningPayload(o.ID, o.AgentID, o.Type, o.Params, o.ExpiresAt)))
				}
				items = append(items, o)
			}
		}
		httpx.JSON(w, 200, map[string]any{"tasks": items})
	}
}

func (s *Service) AgentResult(agentID func(context.Context) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Result json.RawMessage `json:"result"`
			Error  string          `json:"error"`
		}
		if err := httpx.Decode(r, &req); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if len(req.Result) > 8<<20 {
			httpx.Fail(w, r, httpx.BadRequest("result too large"))
			return
		}
		st := "completed"
		if req.Error != "" {
			st = "failed"
		}
		if len(req.Result) == 0 {
			req.Result = json.RawMessage(`null`)
		}
		ct, err := s.DB.Exec(r.Context(), `UPDATE agent_tasks SET status=$3, result=$4, error=$5, finished_at=now()
			WHERE id=$1 AND agent_id=$2 AND status='running'`, chi.URLParam(r, "id"), agentID(r.Context()), st, req.Result, req.Error)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if ct.RowsAffected() == 0 {
			httpx.Fail(w, r, httpx.NewError(404, "not_found", "task not running"))
			return
		}
		httpx.JSON(w, 200, map[string]string{"status": st})
	}
}

// TaskSigningPayload is the canonical byte string signed for each task; the agent rebuilds it identically.
func TaskSigningPayload(id, agentID, typ string, params []byte, exp int64) []byte {
	h := sha256.Sum256(params)
	return []byte(fmt.Sprintf("hostguard-task-v1|%s|%s|%s|%s|%d", id, agentID, typ, hex.EncodeToString(h[:]), exp))
}
