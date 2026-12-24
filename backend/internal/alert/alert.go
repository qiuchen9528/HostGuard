package alert

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

var Statuses = map[string]bool{"new": true, "investigating": true, "confirmed": true, "false_positive": true, "resolved": true, "ignored": true}

type Alert struct {
	ID              string          `json:"id"`
	EventID         string          `json:"event_id"`
	AgentID         string          `json:"agent_id"`
	Hostname        string          `json:"hostname"`
	RuleKey         string          `json:"rule_key"`
	RuleName        string          `json:"rule_name"`
	RuleVersion     string          `json:"rule_version"`
	GroupKey        string          `json:"group_key"`
	IsNovel         bool            `json:"is_novel"`
	IOCHits         json.RawMessage `json:"ioc_hits"`
	Category        string          `json:"category"`
	Severity        string          `json:"severity"`
	Status          string          `json:"status"`
	EventTime       time.Time       `json:"event_time"`
	FirstSeenAt     time.Time       `json:"first_seen_at"`
	LastSeenAt      time.Time       `json:"last_seen_at"`
	OccurrenceCount int             `json:"occurrence_count"`
	ProcessName     *string         `json:"process_name"`
	ParentProcess   *string         `json:"parent_process"`
	UserName        *string         `json:"user_name"`
	Cmdline         *string         `json:"cmdline"`
	RemoteIP        *string         `json:"remote_ip"`
	RemotePort      *int            `json:"remote_port"`
	Summary         string          `json:"summary"`
	AssignedTo      *string         `json:"assigned_to"`
	Normalized      json.RawMessage `json:"normalized,omitempty"`
	LastSample      json.RawMessage `json:"last_sample,omitempty"`
}

const cols = `id::text,event_id,agent_id::text,hostname,rule_key,rule_name,rule_version,category,severity,status,event_time,first_seen_at,last_seen_at,occurrence_count,process_name,parent_process,user_name,cmdline,remote_ip,remote_port,summary,assigned_to::text,group_key,is_novel,COALESCE(ioc_hits,'[]'::jsonb)`

func scan(row interface{ Scan(...any) error }, extra ...any) (Alert, error) {
	var a Alert
	dst := []any{&a.ID, &a.EventID, &a.AgentID, &a.Hostname, &a.RuleKey, &a.RuleName, &a.RuleVersion, &a.Category, &a.Severity, &a.Status, &a.EventTime, &a.FirstSeenAt, &a.LastSeenAt, &a.OccurrenceCount, &a.ProcessName, &a.ParentProcess, &a.UserName, &a.Cmdline, &a.RemoteIP, &a.RemotePort, &a.Summary, &a.AssignedTo, &a.GroupKey, &a.IsNovel, &a.IOCHits}
	return a, row.Scan(append(dst, extra...)...)
}

type Service struct {
	DB    *pgxpool.Pool
	Audit *audit.Logger
}

func filter(r *http.Request) (string, []any) {
	q := r.URL.Query()
	var w []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		w = append(w, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args))))
	}
	if v := httpx.QueryList(r, "severity"); len(v) > 0 {
		add("severity=ANY(?)", v)
	}
	if v := httpx.QueryList(r, "status"); len(v) > 0 {
		add("status=ANY(?)", v)
	}
	if v := httpx.QueryList(r, "category"); len(v) > 0 {
		add("category=ANY(?)", v)
	}
	if q.Get("novel") == "1" {
		w = append(w, "is_novel")
	}
	for _, k := range []string{"agent_id", "rule_key", "hostname", "remote_ip", "user_name", "group_key"} {
		if v := q.Get(k); v != "" {
			add(k+"::text=?", v)
		}
	}
	if v := q.Get("q"); v != "" {
		add("(rule_name ILIKE ? OR hostname ILIKE ? OR cmdline ILIKE ? OR process_name ILIKE ?)", "%"+v+"%")
		w[len(w)-1] = strings.ReplaceAll(w[len(w)-1], "?", fmt.Sprintf("$%d", len(args)))
	}
	if t, err := time.Parse(time.RFC3339, q.Get("from")); err == nil {
		add("last_seen_at>=?", t)
	}
	if t, err := time.Parse(time.RFC3339, q.Get("to")); err == nil {
		add("first_seen_at<=?", t)
	}
	if len(w) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(w, " AND "), args
}

func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	where, args := filter(r)
	var total int
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM alerts`+where, args...).Scan(&total); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	n := len(args)
	args = append(args, limit, offset)
	rows, err := s.DB.Query(r.Context(), fmt.Sprintf(`SELECT %s FROM alerts%s ORDER BY last_seen_at DESC LIMIT $%d OFFSET $%d`, cols, where, n+1, n+2), args...)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Alert{}
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, a)
	}
	httpx.JSON(w, 200, map[string]any{"items": items, "total": total})
}

type Note struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Service) Get(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var norm, sample []byte
	a, err := scan(s.DB.QueryRow(r.Context(), `SELECT `+cols+`,normalized,last_sample FROM alerts WHERE id::text=$1`, id), &norm, &sample)
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	a.Normalized, a.LastSample = norm, sample
	notes := []Note{}
	rows, err := s.DB.Query(r.Context(), `SELECT n.id,u.username,n.content,n.created_at FROM alert_notes n JOIN users u ON u.id=n.user_id WHERE alert_id=$1 ORDER BY n.created_at`, a.ID)
	if err == nil {
		for rows.Next() {
			var n Note
			if rows.Scan(&n.ID, &n.Username, &n.Content, &n.CreatedAt) == nil {
				notes = append(notes, n)
			}
		}
		rows.Close()
	}
	if u := auth.FromContext(r.Context()); !u.Can("sensitive:read") {
		a.Cmdline = mask(a.Cmdline)
		a.LastSample, a.Normalized = nil, nil
	}
	var host map[string]any
	var hn, ip, osn, kv, fv string
	if s.DB.QueryRow(r.Context(), `SELECT hostname,primary_ip,os_name||' '||os_version,kernel_version,falco_version FROM agents WHERE id=$1`, a.AgentID).Scan(&hn, &ip, &osn, &kv, &fv) == nil {
		host = map[string]any{"hostname": hn, "primary_ip": ip, "os": osn, "kernel_version": kv, "falco_version": fv}
	}
	httpx.JSON(w, 200, map[string]any{"alert": a, "notes": notes, "host": host})
}

func mask(p *string) *string {
	if p == nil || len(*p) <= 16 {
		return p
	}
	m := (*p)[:16] + "…(masked)"
	return &m
}

func (s *Service) UpdateStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Status     string  `json:"status"`
		AssignedTo *string `json:"assigned_to"`
		Comment    string  `json:"comment"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !Statuses[req.Status] {
		httpx.Fail(w, r, httpx.BadRequest("invalid status"))
		return
	}
	if (req.Status == "false_positive" || req.Status == "ignored") && strings.TrimSpace(req.Comment) == "" {
		httpx.Fail(w, r, httpx.BadRequest("comment required for this status"))
		return
	}
	id := chi.URLParam(r, "id")
	uid := auth.UserID(r.Context())
	var before string
	if err := s.DB.QueryRow(r.Context(), `SELECT status FROM alerts WHERE id::text=$1`, id).Scan(&before); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE alerts SET status=$2, assigned_to=COALESCE($3::uuid,assigned_to), updated_at=now() WHERE id::text=$1`, id, req.Status, req.AssignedTo); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if strings.TrimSpace(req.Comment) != "" {
		_, _ = s.DB.Exec(r.Context(), `INSERT INTO alert_notes(alert_id,user_id,content) VALUES($1,$2,$3)`, id, uid, "["+before+" → "+req.Status+"] "+req.Comment)
	}
	baselineMerged := false
	if req.Status == "false_positive" {
		baselineMerged = s.acceptBaselineItem(r.Context(), id)
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: "alert.status", ResourceType: "alert", ResourceID: id, Before: map[string]string{"status": before}, After: map[string]any{"status": req.Status, "comment": req.Comment, "baseline_merged": baselineMerged}})
	httpx.JSON(w, 200, map[string]any{"id": id, "status": req.Status, "baseline_merged": baselineMerged})
}

// acceptBaselineItem merges the single artifact behind a baseline_drift alert (op added/modified) into the
// agent's reference snapshot, so the same reviewed change is no longer reported as drift. Other drifted
// items stay untouched; "existing" (pre-existing suspicious) items are never accepted this way.
func (s *Service) acceptBaselineItem(ctx context.Context, alertID string) bool {
	var agentID string
	var norm []byte
	if err := s.DB.QueryRow(ctx, `SELECT agent_id::text, normalized FROM alerts WHERE id::text=$1 AND category='baseline_drift'`, alertID).Scan(&agentID, &norm); err != nil {
		return false
	}
	var n struct {
		Baseline struct {
			Op   string `json:"op"`
			Item struct {
				Kind   string `json:"kind"`
				Key    string `json:"key"`
				Value  string `json:"value"`
				SHA256 string `json:"sha256,omitempty"`
			} `json:"item"`
		} `json:"baseline"`
	}
	if json.Unmarshal(norm, &n) != nil || (n.Baseline.Op != "added" && n.Baseline.Op != "modified") {
		return false
	}
	it := n.Baseline.Item
	if it.Kind == "" || it.Key == "" {
		return false
	}
	var rid int64
	var raw []byte
	if err := s.DB.QueryRow(ctx, `SELECT id, items FROM agent_baselines WHERE agent_id=$1 AND is_reference ORDER BY taken_at DESC LIMIT 1`, agentID).Scan(&rid, &raw); err != nil {
		return false
	}
	var items []map[string]any
	if json.Unmarshal(raw, &items) != nil {
		return false
	}
	new := map[string]any{"kind": it.Kind, "key": it.Key, "value": it.Value}
	if it.SHA256 != "" {
		new["sha256"] = it.SHA256
	}
	replaced := false
	for i, x := range items {
		if x["kind"] == it.Kind && x["key"] == it.Key {
			items[i] = new
			replaced = true
			break
		}
	}
	if !replaced {
		items = append(items, new)
	}
	out, err := json.Marshal(items)
	if err != nil {
		return false
	}
	_, err = s.DB.Exec(ctx, `UPDATE agent_baselines SET items=$2 WHERE id=$1`, rid, out)
	return err == nil
}

func (s *Service) AddNote(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	req.Content = strings.TrimSpace(req.Content)
	if req.Content == "" || len(req.Content) > 8000 {
		httpx.Fail(w, r, httpx.BadRequest("content required (<=8000)"))
		return
	}
	id := chi.URLParam(r, "id")
	uid := auth.UserID(r.Context())
	var nid int64
	if err := s.DB.QueryRow(r.Context(), `INSERT INTO alert_notes(alert_id,user_id,content) SELECT id,$2,$3 FROM alerts WHERE id::text=$1 RETURNING id`, id, uid, req.Content).Scan(&nid); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: "alert.note", ResourceType: "alert", ResourceID: id})
	httpx.JSON(w, 201, map[string]any{"id": nid})
}

func (s *Service) Export(w http.ResponseWriter, r *http.Request) {
	where, args := filter(r)
	rows, err := s.DB.Query(r.Context(), `SELECT `+cols+` FROM alerts`+where+` ORDER BY last_seen_at DESC LIMIT 50000`, args...)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "alert.export", ResourceType: "alert", After: r.URL.RawQuery})
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="alerts.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "severity", "status", "rule", "category", "hostname", "first_seen_at", "last_seen_at", "count", "process", "user", "remote_ip"})
	s2 := func(p *string) string {
		if p == nil {
			return ""
		}
		return safe(*p)
	}
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			break
		}
		_ = cw.Write([]string{a.ID, a.Severity, a.Status, safe(a.RuleName), a.Category, safe(a.Hostname), a.FirstSeenAt.UTC().Format(time.RFC3339), a.LastSeenAt.UTC().Format(time.RFC3339), fmt.Sprint(a.OccurrenceCount), s2(a.ProcessName), s2(a.UserName), s2(a.RemoteIP)})
	}
	cw.Flush()
}

func safe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

const sevRank = `CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END`

type Group struct {
	GroupKey    string    `json:"group_key"`
	RuleKey     string    `json:"rule_key"`
	RuleName    string    `json:"rule_name"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"`
	ProcessName *string   `json:"process_name"`
	Cmdline     *string   `json:"cmdline"`
	Alerts      int       `json:"alerts"`
	Hosts       int       `json:"hosts"`
	Occurrences int64     `json:"occurrences"`
	Open        int       `json:"open"`
	Novel       bool      `json:"novel"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	LatestID    string    `json:"latest_id"`
}

func (s *Service) Groups(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	where, args := filter(r)
	var total int
	if err := s.DB.QueryRow(r.Context(), `SELECT count(DISTINCT group_key) FROM alerts`+where, args...).Scan(&total); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	n := len(args)
	args = append(args, limit, offset)
	rows, err := s.DB.Query(r.Context(), fmt.Sprintf(`SELECT group_key, max(rule_key), max(rule_name), max(category),
		(array_agg(severity ORDER BY %[1]s DESC))[1], max(process_name), (array_agg(cmdline ORDER BY last_seen_at DESC))[1],
		count(*), count(DISTINCT agent_id), sum(occurrence_count), count(*) FILTER (WHERE status IN ('new','investigating')),
		bool_or(is_novel), min(first_seen_at), max(last_seen_at), (array_agg(id::text ORDER BY last_seen_at DESC))[1]
		FROM alerts%[2]s GROUP BY group_key
		ORDER BY count(*) FILTER (WHERE status IN ('new','investigating'))>0 DESC, max(%[1]s) DESC, bool_or(is_novel) DESC, max(last_seen_at) DESC
		LIMIT $%[3]d OFFSET $%[4]d`, sevRank, where, n+1, n+2), args...)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	sens := auth.FromContext(r.Context()).Can("sensitive:read")
	items := []Group{}
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.GroupKey, &g.RuleKey, &g.RuleName, &g.Category, &g.Severity, &g.ProcessName, &g.Cmdline, &g.Alerts, &g.Hosts,
			&g.Occurrences, &g.Open, &g.Novel, &g.FirstSeenAt, &g.LastSeenAt, &g.LatestID); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if !sens {
			g.Cmdline = mask(g.Cmdline)
		}
		items = append(items, g)
	}
	httpx.JSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Service) UpdateGroupStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Status  string `json:"status"`
		Comment string `json:"comment"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !Statuses[req.Status] {
		httpx.Fail(w, r, httpx.BadRequest("invalid status"))
		return
	}
	if (req.Status == "false_positive" || req.Status == "ignored") && strings.TrimSpace(req.Comment) == "" {
		httpx.Fail(w, r, httpx.BadRequest("comment required for this status"))
		return
	}
	key := chi.URLParam(r, "key")
	uid := auth.UserID(r.Context())
	ctx := r.Context()
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `UPDATE alerts SET status=$2, updated_at=now() WHERE group_key=$1 AND status IN ('new','investigating') RETURNING id::text`, key, req.Status)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if strings.TrimSpace(req.Comment) != "" && len(ids) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO alert_notes(alert_id,user_id,content) SELECT unnest($1::uuid[]),$2,$3`, ids, uid, "[批量 → "+req.Status+"] "+req.Comment); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "alert.group_status", ResourceType: "alert_group", ResourceID: key, After: map[string]any{"status": req.Status, "comment": req.Comment, "count": len(ids)}})
	httpx.JSON(w, 200, map[string]any{"updated": len(ids)})
}
