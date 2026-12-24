package report

import (
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/hostguard/hostguard/backend/internal/httpx"
)

const riskWindow = 7 * 24 * time.Hour

var sevWeight = map[string]float64{"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 1}

var catWeight = map[string]float64{
	"reverse_shell":     1.5,
	"webshell":          1.5,
	"persistence":       1.3,
	"malicious_process": 1.2,
	"malicious_script":  1.1,
}

var catStage = map[string]string{
	"webshell":          "initial_access",
	"malicious_script":  "execution",
	"malicious_process": "execution",
	"reverse_shell":     "command_and_control",
	"persistence":       "persistence",
	"custom":            "defense_evasion",
}

type riskAlert struct {
	ID, AgentID, Hostname, RuleName, Category, Severity, Status, Process string
	Novel                                                                bool
	Count                                                                int64
	First, Last                                                          time.Time
}

type Evidence struct {
	AlertID  string    `json:"alert_id"`
	RuleName string    `json:"rule_name"`
	Category string    `json:"category"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Process  string    `json:"process_name"`
	Novel    bool      `json:"is_novel"`
	Count    int64     `json:"occurrence_count"`
	LastSeen time.Time `json:"last_seen_at"`
	Score    float64   `json:"score"`
}

type HostRisk struct {
	AgentID    string     `json:"agent_id"`
	Hostname   string     `json:"hostname"`
	PrimaryIP  string     `json:"primary_ip"`
	Status     string     `json:"status"`
	Score      int        `json:"score"`
	Level      string     `json:"level"`
	Verdict    string     `json:"verdict"`
	Reasons    []string   `json:"reasons"`
	Stages     []string   `json:"stages"`
	OpenAlerts int        `json:"open_alerts"`
	Critical   int        `json:"critical_alerts"`
	LastAlert  *time.Time `json:"last_alert_at"`
	Evidence   []Evidence `json:"evidence,omitempty"`
}

func alertScore(a riskAlert, now time.Time) float64 {
	w := sevWeight[a.Severity]
	if w == 0 {
		w = 1
	}
	c := catWeight[a.Category]
	if c == 0 {
		c = 1
	}
	n := 1.0
	if a.Novel {
		n = 1.5
	}
	age := now.Sub(a.Last).Hours()
	if age < 0 {
		age = 0
	}
	decay := math.Exp(-age / 72)
	occ := 1 + math.Min(math.Log2(float64(max64(a.Count, 1)))*0.1, 0.5)
	return w * c * n * decay * occ
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func Assess(alerts []riskAlert, now time.Time) HostRisk {
	h := HostRisk{Reasons: []string{}, Stages: []string{}}
	raw := 0.0
	cats := map[string]bool{}
	cats24 := map[string]bool{}
	stages := map[string]bool{}
	critC2 := false
	for _, a := range alerts {
		s := alertScore(a, now)
		raw += s
		h.OpenAlerts++
		if a.Severity == "CRITICAL" {
			h.Critical++
			if a.Category == "reverse_shell" || a.Category == "webshell" {
				critC2 = true
			}
		}
		cats[a.Category] = true
		if now.Sub(a.Last) < 24*time.Hour {
			cats24[a.Category] = true
		}
		if st, ok := catStage[a.Category]; ok {
			stages[st] = true
		}
		if h.LastAlert == nil || a.Last.After(*h.LastAlert) {
			t := a.Last
			h.LastAlert = &t
		}
		h.Evidence = append(h.Evidence, Evidence{a.ID, a.RuleName, a.Category, a.Severity, a.Status, a.Process, a.Novel, a.Count, a.Last, math.Round(s*10) / 10})
	}
	sort.Slice(h.Evidence, func(i, j int) bool { return h.Evidence[i].Score > h.Evidence[j].Score })
	for st := range stages {
		h.Stages = append(h.Stages, st)
	}
	sort.Strings(h.Stages)
	h.Score = int(math.Round(100 * (1 - math.Exp(-raw/60))))

	compromised := false
	if critC2 {
		compromised = true
		h.Reasons = append(h.Reasons, "存在未处理的 CRITICAL 反弹 Shell / WebShell 告警")
	}
	if cats["persistence"] && (cats["webshell"] || cats["reverse_shell"] || cats["malicious_process"] || cats["malicious_script"]) {
		compromised = true
		h.Reasons = append(h.Reasons, "恶意执行与持久化行为同时出现")
	}
	if len(cats24) >= 3 {
		compromised = true
		h.Reasons = append(h.Reasons, "24 小时内出现 3 类及以上不同攻击行为")
	}
	switch {
	case compromised:
		h.Level, h.Verdict = "compromised", "疑似失陷"
		if h.Score < 80 {
			h.Score = 80
		}
	case h.Score >= 60:
		h.Level, h.Verdict = "high", "高风险"
	case h.Score >= 25:
		h.Level, h.Verdict = "medium", "中风险"
	case h.Score > 0:
		h.Level, h.Verdict = "low", "低风险"
	default:
		h.Level, h.Verdict = "clean", "未发现异常"
	}
	if !compromised && h.Score > 0 {
		h.Reasons = append(h.Reasons, "按严重级别、类别、首次出现和时间衰减累计评分")
	}
	return h
}

func (s *Service) loadRisk(r *http.Request, agentID string) (map[string]*HostRisk, error) {
	ctx := r.Context()
	now := time.Now().UTC()
	q := `SELECT a.id::text, ag.id::text, ag.hostname, COALESCE(ag.primary_ip,''), ag.status,
		COALESCE(a.rule_name,''), COALESCE(a.category,''), a.severity, a.status, COALESCE(a.process_name,''), a.is_novel,
		a.occurrence_count, a.first_seen_at, a.last_seen_at
		FROM agents ag LEFT JOIN alerts a ON a.agent_id=ag.id AND a.status IN ('new','investigating','confirmed') AND a.last_seen_at>$1
		WHERE NOT ag.revoked`
	args := []any{now.Add(-riskWindow)}
	if agentID != "" {
		q += ` AND ag.id::text=$2`
		args = append(args, agentID)
	}
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	meta := map[string]*HostRisk{}
	groups := map[string][]riskAlert{}
	for rows.Next() {
		var aid, rn, cat, sev, st, proc *string
		var novel *bool
		var cnt *int64
		var first, last *time.Time
		var id, host, ip, hst string
		if err := rows.Scan(&aid, &id, &host, &ip, &hst, &rn, &cat, &sev, &st, &proc, &novel, &cnt, &first, &last); err != nil {
			return nil, err
		}
		if _, ok := meta[id]; !ok {
			meta[id] = &HostRisk{AgentID: id, Hostname: host, PrimaryIP: ip, Status: hst}
			groups[id] = nil
		}
		if aid != nil {
			groups[id] = append(groups[id], riskAlert{ID: *aid, AgentID: id, Hostname: host, RuleName: *rn, Category: *cat, Severity: *sev,
				Status: *st, Process: *proc, Novel: *novel, Count: *cnt, First: *first, Last: *last})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]*HostRisk{}
	for id, m := range meta {
		h := Assess(groups[id], now)
		h.AgentID, h.Hostname, h.PrimaryIP, h.Status = m.AgentID, m.Hostname, m.PrimaryIP, m.Status
		out[id] = &h
	}
	return out, nil
}

func (s *Service) RiskHosts(w http.ResponseWriter, r *http.Request) {
	m, err := s.loadRisk(r, "")
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	level := r.URL.Query().Get("level")
	list := []*HostRisk{}
	summary := map[string]int{"compromised": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}
	for _, h := range m {
		summary[h.Level]++
		if level != "" && !strings.Contains(","+level+",", ","+h.Level+",") {
			continue
		}
		if len(h.Evidence) > 3 {
			h.Evidence = h.Evidence[:3]
		}
		list = append(list, h)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Score != list[j].Score {
			return list[i].Score > list[j].Score
		}
		return list[i].Hostname < list[j].Hostname
	})
	limit, offset := httpx.Page(r)
	total := len(list)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	httpx.JSON(w, 200, map[string]any{"items": list[offset:end], "total": total, "summary": summary, "window_days": 7})
}

func (s *Service) RiskHost(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	m, err := s.loadRisk(r, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	h, ok := m[id]
	if !ok {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if len(h.Evidence) > 50 {
		h.Evidence = h.Evidence[:50]
	}
	httpx.JSON(w, 200, h)
}
