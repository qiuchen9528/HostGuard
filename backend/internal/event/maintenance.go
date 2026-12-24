package event

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/httpx"
	"github.com/jackc/pgx/v5/pgxpool"
)

const selfProtectCategory = "agent_health"

type Maintenance struct {
	DB    *pgxpool.Pool
	Audit *audit.Logger
}

func (m *Maintenance) maxMinutes(ctx context.Context) int {
	max := 240
	var raw []byte
	if err := m.DB.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='maintenance'`).Scan(&raw); err == nil {
		var v struct {
			MaxMinutes int `json:"max_minutes"`
		}
		if json.Unmarshal(raw, &v) == nil && v.MaxMinutes > 0 {
			max = v.MaxMinutes
		}
	}
	return max
}

func (m *Maintenance) Active(ctx context.Context, agentID string, e *Event, now time.Time) (string, bool) {
	if e.Rule.Category != selfProtectCategory {
		return "", false
	}
	var id string
	err := m.DB.QueryRow(ctx, `UPDATE maintenance_windows SET suppressed_count=suppressed_count+1
		WHERE id=(SELECT id FROM maintenance_windows WHERE agent_id=$1 AND cancelled_at IS NULL
			AND starts_at<=$2 AND ends_at>$2 ORDER BY ends_at DESC LIMIT 1) RETURNING id`, agentID, now).Scan(&id)
	if err != nil {
		return "", false
	}
	return id, true
}

type Window struct {
	ID              string     `json:"id"`
	AgentID         string     `json:"agent_id"`
	Hostname        string     `json:"hostname"`
	Reason          string     `json:"reason"`
	StartsAt        time.Time  `json:"starts_at"`
	EndsAt          time.Time  `json:"ends_at"`
	CancelledAt     *time.Time `json:"cancelled_at"`
	SuppressedCount int64      `json:"suppressed_count"`
	State           string     `json:"state"`
	CreatedBy       string     `json:"created_by"`
}

func (m *Maintenance) List(w http.ResponseWriter, r *http.Request) {
	rows, err := m.DB.Query(r.Context(), `SELECT w.id, w.agent_id, a.hostname, w.reason, w.starts_at, w.ends_at, w.cancelled_at,
		w.suppressed_count, coalesce(u.username,''),
		CASE WHEN w.cancelled_at IS NOT NULL THEN 'cancelled' WHEN now()<w.starts_at THEN 'scheduled'
			WHEN now()<w.ends_at THEN 'active' ELSE 'expired' END
		FROM maintenance_windows w JOIN agents a ON a.id=w.agent_id LEFT JOIN users u ON u.id=w.created_by
		ORDER BY w.created_at DESC LIMIT 200`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Window{}
	for rows.Next() {
		var x Window
		if err := rows.Scan(&x.ID, &x.AgentID, &x.Hostname, &x.Reason, &x.StartsAt, &x.EndsAt, &x.CancelledAt, &x.SuppressedCount, &x.CreatedBy, &x.State); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, x)
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

func (m *Maintenance) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID  string    `json:"agent_id"`
		Reason   string    `json:"reason"`
		StartsAt time.Time `json:"starts_at"`
		Minutes  int       `json:"minutes"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, httpx.BadRequest("invalid request"))
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.AgentID == "" || len(req.Reason) < 4 {
		httpx.Fail(w, r, httpx.BadRequest("agent_id and reason (>=4 chars) are required"))
		return
	}
	max := m.maxMinutes(r.Context())
	if req.Minutes <= 0 || req.Minutes > max {
		httpx.Fail(w, r, httpx.BadRequest("minutes must be between 1 and max_minutes"))
		return
	}
	now := time.Now().UTC()
	if req.StartsAt.IsZero() {
		req.StartsAt = now
	}
	if req.StartsAt.Before(now.Add(-time.Minute)) || req.StartsAt.After(now.Add(24*time.Hour)) {
		httpx.Fail(w, r, httpx.BadRequest("starts_at must be within the next 24 hours"))
		return
	}
	ends := req.StartsAt.Add(time.Duration(req.Minutes) * time.Minute)
	uid := auth.UserID(r.Context())
	var id string
	err := m.DB.QueryRow(r.Context(), `INSERT INTO maintenance_windows(agent_id,reason,starts_at,ends_at,created_by)
		VALUES($1,$2,$3,$4,$5) RETURNING id`, req.AgentID, req.Reason, req.StartsAt.UTC(), ends.UTC(), uid).Scan(&id)
	if err != nil {
		httpx.Fail(w, r, httpx.BadRequest("agent not found"))
		return
	}
	_ = m.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: "maintenance.create", ResourceType: "agent", ResourceID: req.AgentID,
		After: map[string]any{"window_id": id, "reason": req.Reason, "starts_at": req.StartsAt.UTC(), "ends_at": ends.UTC()}})
	httpx.JSON(w, 201, map[string]any{"id": id, "starts_at": req.StartsAt.UTC(), "ends_at": ends.UTC()})
}

func (m *Maintenance) Cancel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var agentID string
	err := m.DB.QueryRow(r.Context(), `UPDATE maintenance_windows SET cancelled_at=now() WHERE id=$1 AND cancelled_at IS NULL RETURNING agent_id`, id).Scan(&agentID)
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	_ = m.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "maintenance.cancel", ResourceType: "agent", ResourceID: agentID,
		After: map[string]any{"window_id": id}})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}
