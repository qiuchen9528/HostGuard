package hunt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/hostguard/hostguard/backend/internal/httpx"
)

// Item is one baseline artifact. Key is unique per kind (e.g. "user:root", "cron:/etc/cron.d/x").
type Item struct {
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Value  string `json:"value"`
	SHA256 string `json:"sha256,omitempty"`
}

type Change struct {
	Op         string `json:"op"`
	Item       Item   `json:"item"`
	Old        *Item  `json:"old,omitempty"`
	Suspicious string `json:"suspicious,omitempty"`
}

func Diff(ref, cur []Item) []Change {
	m := map[string]Item{}
	for _, i := range ref {
		m[i.Kind+"|"+i.Key] = i
	}
	var out []Change
	seen := map[string]bool{}
	for _, i := range cur {
		k := i.Kind + "|" + i.Key
		seen[k] = true
		old, ok := m[k]
		switch {
		case !ok:
			out = append(out, Change{Op: "added", Item: i, Suspicious: Suspicious(i)})
		case old.Value != i.Value || old.SHA256 != i.SHA256:
			o := old
			out = append(out, Change{Op: "modified", Item: i, Old: &o, Suspicious: Suspicious(i)})
		}
	}
	for _, i := range ref {
		if !seen[i.Kind+"|"+i.Key] {
			out = append(out, Change{Op: "removed", Item: i})
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if (out[a].Suspicious != "") != (out[b].Suspicious != "") {
			return out[a].Suspicious != ""
		}
		return out[a].Item.Kind+out[a].Item.Key < out[b].Item.Kind+out[b].Item.Key
	})
	return out
}

var (
	downloadExec = regexp.MustCompile(`(?i)(curl|wget|fetch)[^|;]*\|\s*(ba|z|da)?sh|base64\s+-d|/dev/tcp/|nc\s+-e|python[0-9.]*\s+-c|bash\s+-i`)
	tmpPath      = regexp.MustCompile(`(^|[\s="'])(/tmp|/var/tmp|/dev/shm)/`)
)

// Suspicious flags artifacts that look like a backdoor even on the very first (reference) snapshot,
// covering hosts that were already compromised before the agent was installed.
func Suspicious(i Item) string {
	v := i.Value
	switch i.Kind {
	case "user":
		f := strings.Split(v, ":")
		if len(f) >= 3 && f[2] == "0" && !strings.HasPrefix(i.Key, "root") {
			return "非 root 账号 UID 为 0"
		}
	case "cron", "systemd", "rc", "profile":
		if downloadExec.MatchString(v) {
			return "启动项包含下载执行/反弹命令"
		}
		if tmpPath.MatchString(v) {
			return "启动项引用临时目录程序"
		}
	case "ld_preload":
		if strings.TrimSpace(v) != "" {
			return "存在全局 LD_PRELOAD"
		}
	case "suid":
		if tmpPath.MatchString(" "+i.Key) || strings.HasPrefix(i.Key, "/home/") {
			return "非系统目录 SUID 程序"
		}
	case "listen":
		if tmpPath.MatchString(" "+v) || strings.Contains(v, "(deleted)") {
			return "监听进程来自临时目录或已删除文件"
		}
	case "ssh_key":
		if strings.Contains(v, "command=") {
			return "authorized_keys 带强制命令"
		}
	}
	return ""
}

type snap struct {
	ID    int64     `json:"id"`
	Taken time.Time `json:"taken_at"`
	Ref   bool      `json:"is_reference"`
	Items []Item    `json:"items,omitempty"`
	Count int       `json:"item_count"`
}

func (s *Service) latest(ctx context.Context, agentID string, ref bool) (*snap, error) {
	q := `SELECT id, taken_at, is_reference, items FROM agent_baselines WHERE agent_id=$1 ORDER BY taken_at DESC LIMIT 1`
	if ref {
		q = `SELECT id, taken_at, is_reference, items FROM agent_baselines WHERE agent_id=$1 AND is_reference ORDER BY taken_at DESC LIMIT 1`
	}
	var sn snap
	var raw []byte
	if err := s.DB.QueryRow(ctx, q, agentID).Scan(&sn.ID, &sn.Taken, &sn.Ref, &raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	_ = json.Unmarshal(raw, &sn.Items)
	sn.Count = len(sn.Items)
	return &sn, nil
}

// Upload is called by agents (mTLS). The first snapshot becomes the reference; suspicious
// items in it and suspicious additions/changes afterwards are raised as alerts.
func (s *Service) Upload(agentID func(context.Context) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Items []Item `json:"items"`
		}
		if err := httpx.Decode(r, &req); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if len(req.Items) > 20000 {
			httpx.Fail(w, r, httpx.BadRequest("too many items"))
			return
		}
		ctx := r.Context()
		id := agentID(ctx)
		ref, err := s.latest(ctx, id, true)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		var changes []Change
		if ref == nil {
			for _, i := range req.Items {
				if sv := Suspicious(i); sv != "" {
					changes = append(changes, Change{Op: "existing", Item: i, Suspicious: sv})
				}
			}
		} else {
			changes = Diff(ref.Items, req.Items)
		}
		raw, _ := json.Marshal(req.Items)
		if _, err := s.DB.Exec(ctx, `INSERT INTO agent_baselines(agent_id, items, is_reference) VALUES($1,$2,$3)`, id, raw, ref == nil); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		_, _ = s.DB.Exec(ctx, `DELETE FROM agent_baselines WHERE agent_id=$1 AND NOT is_reference AND id NOT IN
			(SELECT id FROM agent_baselines WHERE agent_id=$1 AND NOT is_reference ORDER BY taken_at DESC LIMIT 30)`, id)
		raised := 0
		for _, c := range changes {
			if c.Op == "removed" {
				continue
			}
			sev := "MEDIUM"
			if c.Suspicious != "" {
				sev = "HIGH"
			} else if !sensitiveKind[c.Item.Kind] {
				continue
			}
			if s.raiseDrift(ctx, id, c, sev) == nil {
				raised++
			}
		}
		httpx.JSON(w, 200, map[string]any{"changes": len(changes), "alerts": raised, "reference": ref == nil})
	}
}

var sensitiveKind = map[string]bool{"user": true, "cron": true, "systemd": true, "ssh_key": true, "suid": true, "ld_preload": true, "rc": true}

var opName = map[string]string{"added": "新增", "modified": "变更", "existing": "存量可疑"}

func (s *Service) raiseDrift(ctx context.Context, agentID string, c Change, sev string) error {
	h := sha256.Sum256([]byte(agentID + "|" + c.Op + "|" + c.Item.Kind + "|" + c.Item.Key + "|" + c.Item.Value + "|" + c.Item.SHA256))
	eid := "baseline-" + hex.EncodeToString(h[:16])
	name := "基线" + opName[c.Op] + ": " + c.Item.Kind
	summary := name + " " + c.Item.Key
	if c.Suspicious != "" {
		summary += "（" + c.Suspicious + "）"
	}
	norm, _ := json.Marshal(map[string]any{"baseline": c})
	val := c.Item.Value
	_, err := s.DB.Exec(ctx, `INSERT INTO alerts(event_id,dedup_key,agent_id,hostname,rule_key,rule_name,category,severity,status,event_time,first_seen_at,last_seen_at,
		cmdline,summary,normalized,last_sample)
		SELECT $1,$1,a.id,a.hostname,'hostguard.baseline.'||$2,$3,'baseline_drift',$4,'new',now(),now(),now(),$5,$6,$7,$7 FROM agents a WHERE a.id=$8
		ON CONFLICT (event_id) DO NOTHING`, eid, c.Item.Kind, name, sev, val, summary, norm, agentID)
	return err
}

func (s *Service) Baseline(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ref, err := s.latest(r.Context(), id, true)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	cur, err := s.latest(r.Context(), id, false)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	out := map[string]any{"reference": nil, "current": nil, "changes": []Change{}, "suspicious": []Change{}}
	if ref == nil || cur == nil {
		httpx.JSON(w, 200, out)
		return
	}
	susp := []Change{}
	for _, i := range cur.Items {
		if sv := Suspicious(i); sv != "" {
			susp = append(susp, Change{Op: "existing", Item: i, Suspicious: sv})
		}
	}
	ch := Diff(ref.Items, cur.Items)
	if ch == nil {
		ch = []Change{}
	}
	counts := map[string]int{}
	for _, i := range cur.Items {
		counts[i.Kind]++
	}
	ref.Items, cur.Items = nil, nil
	out["reference"], out["current"], out["changes"], out["suspicious"], out["kinds"] = ref, cur, ch, susp, counts
	httpx.JSON(w, 200, out)
}

// Rebase promotes the latest snapshot to be the new reference after an operator reviewed the drift.
func (s *Service) Rebase(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ct, err := s.DB.Exec(r.Context(), `UPDATE agent_baselines SET is_reference = (id = (SELECT max(id) FROM agent_baselines WHERE agent_id=$1)) WHERE agent_id=$1`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.NewError(404, "not_found", "no baseline"))
		return
	}
	if s.Audit != nil {
		_ = s.Audit.Record(r.Context(), r, auditEntry("baseline.rebase", "agent", id, nil))
	}
	httpx.JSON(w, 200, map[string]string{"status": "ok"})
}
