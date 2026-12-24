package hunt

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

type Service struct {
	DB    *pgxpool.Pool
	Audit *audit.Logger
	Sign  func([]byte) []byte
}

var stageOf = map[string]string{
	"webshell":          "initial_access",
	"malicious_script":  "execution",
	"malicious_process": "execution",
	"reverse_shell":     "command_and_control",
	"persistence":       "persistence",
	"custom":            "defense_evasion",
	"baseline_drift":    "persistence",
	"ioc":               "command_and_control",
	"agent_health":      "defense_evasion",
}

var stageOrder = []string{"initial_access", "execution", "persistence", "defense_evasion", "command_and_control"}

var sevRank = map[string]int{"INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}

type Node struct {
	AlertID  string    `json:"alert_id"`
	Time     time.Time `json:"time"`
	RuleName string    `json:"rule_name"`
	Category string    `json:"category"`
	Stage    string    `json:"stage"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Process  *string   `json:"process_name"`
	Parent   *string   `json:"parent_process"`
	Cmdline  *string   `json:"cmdline"`
	User     *string   `json:"user_name"`
	RemoteIP *string   `json:"remote_ip"`
	PID      *int64    `json:"pid"`
	PPID     *int64    `json:"ppid"`
	GroupKey string    `json:"group_key"`
	Novel    bool      `json:"is_novel"`
	Count    int64     `json:"occurrence_count"`
	ParentID string    `json:"parent_alert_id,omitempty"`
	LinkBy   string    `json:"link_by,omitempty"`
	SID      int64     `json:"sid,omitempty"`
	APIDs    []int64   `json:"ancestor_pids,omitempty"`
	ANames   []string  `json:"ancestor_names,omitempty"`
}

var genericNames = map[string]bool{"systemd": true, "init": true, "containerd-shim": true, "containerd": true, "dockerd": true, "runc": true, "sshd": true, "cron": true, "sudo": true, "su": true, "bash": true, "sh": true, "zsh": true, "tmux: server": true, "screen": true}

func fieldInt(of map[string]any, k string) int64 {
	switch v := of[k].(type) {
	case float64:
		return int64(v)
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	return 0
}

func (n *Node) fillAncestry(of map[string]any) {
	n.SID = fieldInt(of, "proc.sid")
	for i := 2; i <= 4; i++ {
		if p := fieldInt(of, "proc.apid["+strconv.Itoa(i)+"]"); p > 1 {
			n.APIDs = append(n.APIDs, p)
		}
		if s, ok := of["proc.aname["+strconv.Itoa(i)+"]"].(string); ok && s != "" && s != "<NA>" && !genericNames[s] {
			n.ANames = append(n.ANames, s)
		}
	}
}

type Incident struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Hostname  string    `json:"hostname"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Severity  string    `json:"severity"`
	Stages    []string  `json:"stages"`
	Alerts    int       `json:"alert_count"`
	Chained   bool      `json:"chained"`
	Title     string    `json:"title"`
	Nodes     []Node    `json:"nodes,omitempty"`
	EdgeCount int       `json:"edge_count"`
}

const gap = 30 * time.Minute

func (s *Service) loadNodes(r *http.Request, agentID string, from, to time.Time) (map[string][]Node, map[string]string, error) {
	q := `SELECT a.id::text, a.agent_id::text, a.hostname, a.event_time, a.rule_name, a.category, a.severity, a.status, a.process_name, a.parent_process,
		a.cmdline, a.user_name, a.remote_ip, (a.normalized->'process'->>'pid')::bigint, (a.normalized->'process'->>'ppid')::bigint, COALESCE(a.normalized->'raw'->'output_fields','{}'::jsonb), a.group_key, a.is_novel, a.occurrence_count
		FROM alerts a WHERE a.event_time BETWEEN $1 AND $2 AND ($3 = '' OR a.agent_id::text = $3) ORDER BY a.agent_id, a.event_time LIMIT 5000`
	rows, err := s.DB.Query(r.Context(), q, from, to, agentID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	by := map[string][]Node{}
	hosts := map[string]string{}
	for rows.Next() {
		var n Node
		var ag, host string
		var of map[string]any
		if err := rows.Scan(&n.AlertID, &ag, &host, &n.Time, &n.RuleName, &n.Category, &n.Severity, &n.Status, &n.Process, &n.Parent,
			&n.Cmdline, &n.User, &n.RemoteIP, &n.PID, &n.PPID, &of, &n.GroupKey, &n.Novel, &n.Count); err != nil {
			return nil, nil, err
		}
		n.fillAncestry(of)
		n.Stage = stageOf[n.Category]
		if n.Stage == "" {
			n.Stage = "execution"
		}
		by[ag] = append(by[ag], n)
		hosts[ag] = host
	}
	return by, hosts, rows.Err()
}

// Link connects each alert to the most recent earlier alert in its process lineage.
// Priority: parent pid, ancestor pid, same pid, same session, parent name, ancestor name.
func Link(nodes []Node) int {
	byPID := map[int64]int{}
	bySID := map[int64]int{}
	byName := map[string]int{}
	edges := 0
	for i := range nodes {
		n := &nodes[i]
		set := func(j int, ok bool, how string) {
			if n.ParentID == "" && ok && j != i {
				n.ParentID, n.LinkBy = nodes[j].AlertID, how
			}
		}
		if n.PPID != nil {
			j, ok := byPID[*n.PPID]
			set(j, ok, "ppid")
		}
		for _, a := range n.APIDs {
			j, ok := byPID[a]
			set(j, ok, "ancestor")
		}
		if n.PID != nil {
			j, ok := byPID[*n.PID]
			set(j, ok, "same_process")
		}
		if n.SID > 1 {
			j, ok := bySID[n.SID]
			set(j, ok, "session")
		}
		if n.Parent != nil && !genericNames[*n.Parent] {
			j, ok := byName[*n.Parent]
			set(j, ok, "parent_name")
		}
		for _, a := range n.ANames {
			j, ok := byName[a]
			set(j, ok, "ancestor_name")
		}
		if n.ParentID != "" {
			edges++
		}
		if n.PID != nil {
			byPID[*n.PID] = i
		}
		if n.SID > 1 {
			bySID[n.SID] = i
		}
		if n.Process != nil {
			byName[*n.Process] = i
		}
	}
	return edges
}

// Cluster splits a time-ordered node list into incidents separated by gaps longer than 30 minutes.
func Cluster(agentID, host string, nodes []Node) []Incident {
	var out []Incident
	start := 0
	flush := func(end int) {
		seg := append([]Node(nil), nodes[start:end]...)
		inc := Incident{AgentID: agentID, Hostname: host, Start: seg[0].Time, End: seg[len(seg)-1].Time, Alerts: len(seg), Nodes: seg}
		inc.ID = agentID + ":" + strconv.FormatInt(inc.Start.Unix(), 10)
		inc.EdgeCount = Link(inc.Nodes)
		seen := map[string]bool{}
		top := ""
		for _, n := range seg {
			seen[n.Stage] = true
			if sevRank[n.Severity] > sevRank[inc.Severity] {
				inc.Severity, top = n.Severity, n.RuleName
			}
		}
		for _, st := range stageOrder {
			if seen[st] {
				inc.Stages = append(inc.Stages, st)
			}
		}
		inc.Chained = len(inc.Stages) >= 2 || inc.EdgeCount > 0
		inc.Title = top
		if len(seg) > 1 {
			inc.Title += " 等 " + strconv.Itoa(len(seg)) + " 条告警"
		}
		out = append(out, inc)
	}
	for i := 1; i <= len(nodes); i++ {
		if i == len(nodes) || nodes[i].Time.Sub(nodes[i-1].Time) > gap {
			flush(i)
			start = i
		}
	}
	return out
}

func window(r *http.Request) (time.Time, time.Time) {
	h, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if h <= 0 || h > 24*30 {
		h = 72
	}
	to := time.Now()
	return to.Add(-time.Duration(h) * time.Hour), to
}

func (s *Service) Incidents(w http.ResponseWriter, r *http.Request) {
	from, to := window(r)
	by, hosts, err := s.loadNodes(r, r.URL.Query().Get("agent_id"), from, to)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	chainedOnly := r.URL.Query().Get("chained") == "1"
	items := []Incident{}
	for ag, nodes := range by {
		for _, inc := range Cluster(ag, hosts[ag], nodes) {
			if chainedOnly && !inc.Chained {
				continue
			}
			inc.Nodes = nil
			items = append(items, inc)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Chained != items[j].Chained {
			return items[i].Chained
		}
		if sevRank[items[i].Severity] != sevRank[items[j].Severity] {
			return sevRank[items[i].Severity] > sevRank[items[j].Severity]
		}
		return items[i].End.After(items[j].End)
	})
	if len(items) > 200 {
		items = items[:200]
	}
	httpx.JSON(w, 200, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) Incident(w http.ResponseWriter, r *http.Request) {
	raw := chi.URLParam(r, "id")
	if u, err := url.PathUnescape(raw); err == nil {
		raw = u
	}
	ag, ts, ok := cut(raw)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if !ok || err != nil {
		httpx.Fail(w, r, httpx.BadRequest("invalid incident id"))
		return
	}
	start := time.Unix(sec, 0)
	by, hosts, err := s.loadNodes(r, ag, start.Add(-gap), start.Add(7*24*time.Hour))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	for _, inc := range Cluster(ag, hosts[ag], by[ag]) {
		if inc.Start.Unix() == sec {
			httpx.JSON(w, 200, inc)
			return
		}
	}
	httpx.Fail(w, r, httpx.NewError(404, "not_found", "incident not found"))
}

func cut(s string) (string, string, bool) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}
