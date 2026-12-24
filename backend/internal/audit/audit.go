package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/hostguard/hostguard/backend/internal/httpx"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Logger struct{ DB *pgxpool.Pool }

type Entry struct {
	UserID       string
	Action       string
	ResourceType string
	ResourceID   string
	Before       any
	After        any
}

func marshal(v any) []byte {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func (l *Logger) Record(ctx context.Context, r *http.Request, e Entry) error {
	var uid any
	if e.UserID != "" {
		uid = e.UserID
	}
	_, err := l.DB.Exec(ctx, `INSERT INTO audit_logs(user_id,action,resource_type,resource_id,before_data,after_data,source_ip,request_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, uid, e.Action, e.ResourceType, e.ResourceID,
		marshal(e.Before), marshal(e.After), httpx.ClientIP(r), httpx.RequestID(ctx))
	if err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}

type Row struct {
	ID           string          `json:"id"`
	UserID       *string         `json:"user_id"`
	Username     *string         `json:"username"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Before       json.RawMessage `json:"before_data"`
	After        json.RawMessage `json:"after_data"`
	SourceIP     string          `json:"source_ip"`
	RequestID    string          `json:"request_id"`
	CreatedAt    time.Time       `json:"created_at"`
}

func (l *Logger) List(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	q := r.URL.Query()
	rows, err := l.DB.Query(r.Context(), `SELECT a.id,a.user_id::text,u.username,a.action,a.resource_type,a.resource_id,
		COALESCE(a.before_data,'null'),COALESCE(a.after_data,'null'),a.source_ip,a.request_id,a.created_at
		FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id
		WHERE ($1='' OR a.action=$1) AND ($2='' OR a.resource_type=$2) AND ($3='' OR u.username=$3)
		ORDER BY a.created_at DESC LIMIT $4 OFFSET $5`, q.Get("action"), q.Get("resource_type"), q.Get("username"), limit, offset)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []Row{}
	for rows.Next() {
		var x Row
		if err := rows.Scan(&x.ID, &x.UserID, &x.Username, &x.Action, &x.ResourceType, &x.ResourceID, &x.Before, &x.After, &x.SourceIP, &x.RequestID, &x.CreatedAt); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var total int
	if err := l.DB.QueryRow(r.Context(), `SELECT count(*) FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id
		WHERE ($1='' OR a.action=$1) AND ($2='' OR a.resource_type=$2) AND ($3='' OR u.username=$3)`,
		q.Get("action"), q.Get("resource_type"), q.Get("username")).Scan(&total); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out, "total": total, "limit": limit, "offset": offset})
}
