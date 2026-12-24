package rule

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

type Signer interface{ Sign([]byte) []byte }

type Service struct {
	DB      *pgxpool.Pool
	Audit   *audit.Logger
	Signer  Signer
	AgentID func(*http.Request) string
}

var (
	keyRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,127}$`)
	categories = map[string]bool{"reverse_shell": true, "malicious_script": true, "malicious_process": true, "webshell": true, "persistence": true, "agent_health": true, "custom": true}
	severities = map[string]bool{"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "INFO": true}
	priorities = map[string]bool{"EMERGENCY": true, "ALERT": true, "CRITICAL": true, "ERROR": true, "WARNING": true, "NOTICE": true, "INFORMATIONAL": true, "INFO": true, "DEBUG": true}
)

type Validation struct {
	Valid    bool     `json:"valid"`
	Errors   []string `json:"errors"`
	Warnings []string `json:"warnings"`
	Rules    []string `json:"rules"`
}

func parensBalanced(s string) bool {
	depth := 0
	var quote rune
	escaped := false
	for _, r := range s {
		if quote != 0 {
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && quote == 0
}

func Validate(content string) Validation {
	v := Validation{Errors: []string{}, Warnings: []string{}, Rules: []string{}}
	var items []map[string]any
	if err := yaml.Unmarshal([]byte(content), &items); err != nil {
		v.Errors = append(v.Errors, "yaml: "+err.Error())
		return v
	}
	if len(items) == 0 {
		v.Errors = append(v.Errors, "empty rule file")
	}
	for i, it := range items {
		if name, ok := it["rule"].(string); ok {
			for _, f := range []string{"desc", "condition", "output", "priority"} {
				if s, _ := it[f].(string); strings.TrimSpace(s) == "" {
					v.Errors = append(v.Errors, fmt.Sprintf("rule %q: missing %s", name, f))
				}
			}
			if p, _ := it["priority"].(string); p != "" && !priorities[strings.ToUpper(p)] {
				v.Errors = append(v.Errors, fmt.Sprintf("rule %q: invalid priority %s", name, p))
			}
			if c, _ := it["condition"].(string); !parensBalanced(c) {
				v.Errors = append(v.Errors, fmt.Sprintf("rule %q: unbalanced parentheses", name))
			}
			if _, ok := it["tags"]; !ok {
				v.Warnings = append(v.Warnings, fmt.Sprintf("rule %q: no tags", name))
			}
			v.Rules = append(v.Rules, name)
		} else if _, ok := it["macro"]; ok {
		} else if _, ok := it["list"]; ok {
		} else if _, ok := it["required_engine_version"]; ok {
		} else {
			v.Errors = append(v.Errors, fmt.Sprintf("item %d: unknown element", i))
		}
	}
	v.Valid = len(v.Errors) == 0
	return v
}

type Rule struct {
	ID                 string          `json:"id"`
	RuleKey            string          `json:"rule_key"`
	Name               string          `json:"name"`
	Category           string          `json:"category"`
	Severity           string          `json:"severity"`
	Description        string          `json:"description"`
	FalsePositiveNotes string          `json:"false_positive_notes"`
	YAMLContent        string          `json:"yaml_content"`
	SupportedOS        json.RawMessage `json:"supported_os"`
	MinFalcoVersion    string          `json:"min_falco_version"`
	MaxFalcoVersion    string          `json:"max_falco_version"`
	Enabled            bool            `json:"enabled"`
	Builtin            bool            `json:"builtin"`
	Version            int             `json:"version"`
	Status             string          `json:"status"`
	ValidationResult   json.RawMessage `json:"validation_result"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const cols = `id::text,rule_key,name,category,severity,description,false_positive_notes,yaml_content,supported_os,min_falco_version,max_falco_version,enabled,builtin,version,status,validation_result,updated_at`

func scan(row interface{ Scan(...any) error }) (Rule, error) {
	var r Rule
	err := row.Scan(&r.ID, &r.RuleKey, &r.Name, &r.Category, &r.Severity, &r.Description, &r.FalsePositiveNotes, &r.YAMLContent, &r.SupportedOS, &r.MinFalcoVersion, &r.MaxFalcoVersion, &r.Enabled, &r.Builtin, &r.Version, &r.Status, &r.ValidationResult, &r.UpdatedAt)
	return r, err
}

func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rows, err := s.DB.Query(r.Context(), `SELECT `+cols+` FROM rules WHERE ($1='' OR category=$1) AND ($2='' OR severity=$2) AND ($3='' OR name ILIKE '%'||$3||'%' OR rule_key ILIKE '%'||$3||'%') ORDER BY category, rule_key`, q.Get("category"), q.Get("severity"), q.Get("q"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Rule{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, x)
	}
	httpx.JSON(w, 200, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) Get(w http.ResponseWriter, r *http.Request) {
	x, err := scan(s.DB.QueryRow(r.Context(), `SELECT `+cols+` FROM rules WHERE id::text=$1`, chi.URLParam(r, "id")))
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	type hist struct {
		Version   int       `json:"version"`
		Reason    string    `json:"change_reason"`
		CreatedAt time.Time `json:"created_at"`
	}
	h := []hist{}
	rows, err := s.DB.Query(r.Context(), `SELECT version,change_reason,created_at FROM rule_history WHERE rule_id=$1 ORDER BY version DESC`, x.ID)
	if err == nil {
		for rows.Next() {
			var e hist
			if rows.Scan(&e.Version, &e.Reason, &e.CreatedAt) == nil {
				h = append(h, e)
			}
		}
		rows.Close()
	}
	httpx.JSON(w, 200, map[string]any{"rule": x, "history": h})
}

type upsertReq struct {
	RuleKey            string   `json:"rule_key"`
	Name               string   `json:"name"`
	Category           string   `json:"category"`
	Severity           string   `json:"severity"`
	Description        string   `json:"description"`
	FalsePositiveNotes string   `json:"false_positive_notes"`
	YAMLContent        string   `json:"yaml_content"`
	SupportedOS        []string `json:"supported_os"`
	MinFalcoVersion    string   `json:"min_falco_version"`
	MaxFalcoVersion    string   `json:"max_falco_version"`
	Enabled            *bool    `json:"enabled"`
	ChangeReason       string   `json:"change_reason"`
}

func (q *upsertReq) check(create bool) error {
	if create && !keyRe.MatchString(q.RuleKey) {
		return httpx.BadRequest("invalid rule_key")
	}
	if strings.TrimSpace(q.Name) == "" || !categories[q.Category] || !severities[q.Severity] || strings.TrimSpace(q.YAMLContent) == "" {
		return httpx.BadRequest("name, valid category, severity and yaml_content required")
	}
	if q.SupportedOS == nil {
		q.SupportedOS = []string{}
	}
	return nil
}

func (s *Service) ValidateHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		YAMLContent string `json:"yaml_content"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, Validate(req.YAMLContent))
}

func (s *Service) Create(w http.ResponseWriter, r *http.Request) {
	var req upsertReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := req.check(true); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	v := Validate(req.YAMLContent)
	vb, _ := json.Marshal(v)
	os, _ := json.Marshal(req.SupportedOS)
	status := "validated"
	if !v.Valid {
		status = "invalid"
	}
	en := req.Enabled == nil || *req.Enabled
	uid := auth.UserID(r.Context())
	var id string
	err := s.DB.QueryRow(r.Context(), `INSERT INTO rules(rule_key,name,category,severity,description,false_positive_notes,yaml_content,supported_os,min_falco_version,max_falco_version,enabled,status,validation_result,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT (rule_key) DO NOTHING RETURNING id::text`,
		req.RuleKey, req.Name, req.Category, req.Severity, req.Description, req.FalsePositiveNotes, req.YAMLContent, os, req.MinFalcoVersion, req.MaxFalcoVersion, en, status, vb, uid).Scan(&id)
	if err != nil {
		httpx.Fail(w, r, httpx.Conflict("rule_key exists"))
		return
	}
	_, _ = s.DB.Exec(r.Context(), `INSERT INTO rule_history(rule_id,version,yaml_content,change_reason,changed_by) VALUES($1,1,$2,$3,$4)`, id, req.YAMLContent, nz(req.ChangeReason, "created"), uid)
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: "rule.create", ResourceType: "rule", ResourceID: id, After: req})
	httpx.JSON(w, 201, map[string]any{"id": id, "validation": v})
}

func nz(a, b string) string {
	if strings.TrimSpace(a) == "" {
		return b
	}
	return a
}

func (s *Service) Update(w http.ResponseWriter, r *http.Request) {
	var req upsertReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := req.check(false); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	before, err := scan(s.DB.QueryRow(r.Context(), `SELECT `+cols+` FROM rules WHERE id::text=$1`, id))
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	v := Validate(req.YAMLContent)
	vb, _ := json.Marshal(v)
	os, _ := json.Marshal(req.SupportedOS)
	status := "validated"
	if !v.Valid {
		status = "invalid"
	}
	en := before.Enabled
	if req.Enabled != nil {
		en = *req.Enabled
	}
	nv := before.Version
	if req.YAMLContent != before.YAMLContent {
		nv++
	}
	uid := auth.UserID(r.Context())
	if _, err := s.DB.Exec(r.Context(), `UPDATE rules SET name=$2,category=$3,severity=$4,description=$5,false_positive_notes=$6,yaml_content=$7,supported_os=$8,min_falco_version=$9,max_falco_version=$10,enabled=$11,status=$12,validation_result=$13,version=$14,updated_at=now() WHERE id=$1`,
		before.ID, req.Name, req.Category, req.Severity, req.Description, req.FalsePositiveNotes, req.YAMLContent, os, req.MinFalcoVersion, req.MaxFalcoVersion, en, status, vb, nv); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if nv != before.Version {
		_, _ = s.DB.Exec(r.Context(), `INSERT INTO rule_history(rule_id,version,yaml_content,change_reason,changed_by) VALUES($1,$2,$3,$4,$5)`, before.ID, nv, req.YAMLContent, nz(req.ChangeReason, "updated"), uid)
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: "rule.update", ResourceType: "rule", ResourceID: before.ID, Before: before, After: req})
	httpx.JSON(w, 200, map[string]any{"id": before.ID, "version": nv, "validation": v})
}

type Manifest struct {
	Version   string            `json:"version"`
	SHA256    string            `json:"sha256"`
	Files     map[string]string `json:"files"`
	RuleCount int               `json:"rule_count"`
	CreatedAt time.Time         `json:"created_at"`
}

func (s *Service) BuildBundle(r *http.Request) (string, error) {
	ctx := r.Context()
	rows, err := s.DB.Query(ctx, `SELECT rule_key,yaml_content FROM rules WHERE enabled AND status='validated' ORDER BY rule_key`)
	if err != nil {
		return "", err
	}
	type f struct{ k, c string }
	var files []f
	for rows.Next() {
		var x f
		if err := rows.Scan(&x.k, &x.c); err != nil {
			rows.Close()
			return "", err
		}
		files = append(files, x)
	}
	rows.Close()
	if len(files) == 0 {
		return "", httpx.BadRequest("no enabled validated rules")
	}
	now := time.Now().UTC()
	m := Manifest{Version: now.Format("2006.01.02-150405"), Files: map[string]string{}, RuleCount: len(files), CreatedAt: now}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, x := range files {
		name := "hostguard_" + strings.ReplaceAll(x.k, ".", "_") + ".yaml"
		h := sha256.Sum256([]byte(x.c))
		m.Files[name] = hex.EncodeToString(h[:])
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(x.c)), ModTime: now})
		_, _ = tw.Write([]byte(x.c))
	}
	_ = tw.Close()
	_ = gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	m.SHA256 = hex.EncodeToString(sum[:])
	mb, _ := json.Marshal(m)
	sig := base64.StdEncoding.EncodeToString(s.Signer.Sign(mb))
	_, err = s.DB.Exec(ctx, `INSERT INTO rule_bundles(version,manifest,signature,archive,sha256,created_by) VALUES($1,$2,$3,$4,$5,NULLIF($6,'')::uuid) ON CONFLICT (version) DO NOTHING`, m.Version, mb, sig, buf.Bytes(), m.SHA256, auth.UserID(ctx))
	return m.Version, err
}

type Selector struct {
	AgentIDs []string `json:"agent_ids,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	All      bool     `json:"all"`
}

func (s *Service) Deploy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version        string   `json:"version"`
		Stage          string   `json:"stage"`
		RolloutPercent int      `json:"rollout_percent"`
		Selector       Selector `json:"target_selector"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.Stage == "" {
		req.Stage = "test"
	}
	if req.Stage != "test" && req.Stage != "canary" && req.Stage != "full" {
		httpx.Fail(w, r, httpx.BadRequest("stage must be test|canary|full"))
		return
	}
	if req.RolloutPercent <= 0 || req.RolloutPercent > 100 {
		req.RolloutPercent = 100
	}
	if !req.Selector.All && len(req.Selector.AgentIDs) == 0 && len(req.Selector.Tags) == 0 {
		httpx.Fail(w, r, httpx.BadRequest("target_selector required"))
		return
	}
	if req.Version == "" {
		v, err := s.BuildBundle(r)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		req.Version = v
	}
	id, n, err := s.createDeployment(r, req.Version, req.Stage, req.RolloutPercent, req.Selector)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "rule.deploy", ResourceType: "deployment", ResourceID: id, After: req})
	httpx.JSON(w, 201, map[string]any{"id": id, "version": req.Version, "total_agents": n})
}

func (s *Service) createDeployment(r *http.Request, version, stage string, pct int, sel Selector) (string, int, error) {
	ctx := r.Context()
	var exists bool
	_ = s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rule_bundles WHERE version=$1)`, version).Scan(&exists)
	if !exists {
		return "", 0, httpx.BadRequest("unknown bundle version")
	}
	var prev *string
	_ = s.DB.QueryRow(ctx, `SELECT rule_version FROM rule_deployments WHERE success_agents>0 AND rule_version<>$1 ORDER BY created_at DESC LIMIT 1`, version).Scan(&prev)
	sb, _ := json.Marshal(sel)
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback(ctx)
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO rule_deployments(rule_version,previous_version,target_selector,rollout_percent,stage,created_by) VALUES($1,$2,$3,$4,$5,NULLIF($6,'')::uuid) RETURNING id::text`, version, prev, sb, pct, stage, auth.UserID(ctx)).Scan(&id); err != nil {
		return "", 0, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO deployment_targets(deployment_id,agent_id)
		SELECT $1, a.id FROM agents a WHERE NOT a.revoked AND (
		  $2 OR a.id::text=ANY($3) OR EXISTS(SELECT 1 FROM agent_tags t WHERE t.agent_id=a.id AND t.tag=ANY($4)))
		  AND (abs(hashtext(a.id::text)) % 100) < $5`, id, sel.All, nz2(sel.AgentIDs), nz2(sel.Tags), pct)
	if err != nil {
		return "", 0, err
	}
	n := int(tag.RowsAffected())
	if _, err := tx.Exec(ctx, `UPDATE rule_deployments SET total_agents=$2 WHERE id=$1`, id, n); err != nil {
		return "", 0, err
	}
	return id, n, tx.Commit(ctx)
}

func nz2(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (s *Service) Rollback(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var prev *string
	var sel []byte
	if err := s.DB.QueryRow(r.Context(), `SELECT previous_version,target_selector FROM rule_deployments WHERE id::text=$1`, id).Scan(&prev, &sel); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if prev == nil {
		httpx.Fail(w, r, httpx.Conflict("no previous version to roll back to"))
		return
	}
	var sl Selector
	_ = json.Unmarshal(sel, &sl)
	_, _ = s.DB.Exec(r.Context(), `UPDATE rule_deployments SET status='rolled_back',finished_at=now() WHERE id::text=$1`, id)
	nid, n, err := s.createDeployment(r, *prev, "full", 100, sl)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "rule.rollback", ResourceType: "deployment", ResourceID: id, After: map[string]any{"new_deployment": nid, "version": *prev}})
	httpx.JSON(w, 201, map[string]any{"id": nid, "version": *prev, "total_agents": n})
}

func (s *Service) ListDeployments(w http.ResponseWriter, r *http.Request) {
	limit, offset := httpx.Page(r)
	rows, err := s.DB.Query(r.Context(), `SELECT id::text,rule_version,previous_version,target_selector,rollout_percent,stage,status,total_agents,success_agents,failed_agents,created_at,finished_at FROM rule_deployments ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, ver, stage, st string
		var prev *string
		var sel []byte
		var pct, tot, ok, fail int
		var ca time.Time
		var fa *time.Time
		if err := rows.Scan(&id, &ver, &prev, &sel, &pct, &stage, &st, &tot, &ok, &fail, &ca, &fa); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, map[string]any{"id": id, "rule_version": ver, "previous_version": prev, "target_selector": json.RawMessage(sel), "rollout_percent": pct, "stage": stage, "status": st, "total_agents": tot, "success_agents": ok, "failed_agents": fail, "created_at": ca, "finished_at": fa})
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

func (s *Service) ListBundles(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.Query(r.Context(), `SELECT version,manifest,sha256,created_at FROM rule_bundles ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var v, sh string
		var m []byte
		var ca time.Time
		if rows.Scan(&v, &m, &sh, &ca) == nil {
			items = append(items, map[string]any{"version": v, "manifest": json.RawMessage(m), "sha256": sh, "created_at": ca})
		}
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

func (s *Service) CreateBundle(w http.ResponseWriter, r *http.Request) {
	v, err := s.BuildBundle(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "rule.bundle", ResourceType: "bundle", ResourceID: v})
	httpx.JSON(w, 201, map[string]string{"version": v})
}

func (s *Service) AgentManifest(w http.ResponseWriter, r *http.Request) {
	aid := s.AgentID(r)
	var depID, ver, sig string
	var m []byte
	err := s.DB.QueryRow(r.Context(), `SELECT d.id::text,b.version,b.manifest,b.signature FROM deployment_targets t
		JOIN rule_deployments d ON d.id=t.deployment_id JOIN rule_bundles b ON b.version=d.rule_version
		WHERE t.agent_id=$1 AND d.status IN ('running','completed') ORDER BY d.created_at DESC LIMIT 1`, aid).Scan(&depID, &ver, &m, &sig)
	if err != nil {
		httpx.JSON(w, 200, map[string]any{"version": nil})
		return
	}
	httpx.JSON(w, 200, map[string]any{"deployment_id": depID, "version": ver, "manifest": base64.StdEncoding.EncodeToString(m), "signature": sig})
}

var bundleCache sync.Map

func (s *Service) AgentDownload(w http.ResponseWriter, r *http.Request) {
	v := chi.URLParam(r, "version")
	var a []byte
	if c, ok := bundleCache.Load(v); ok {
		a = c.([]byte)
	} else {
		if err := s.DB.QueryRow(r.Context(), `SELECT archive FROM rule_bundles WHERE version=$1`, v).Scan(&a); err != nil {
			httpx.Fail(w, r, httpx.ErrNotFound)
			return
		}
		bundleCache.Store(v, a)
	}
	w.Header().Set("Content-Type", "application/gzip")
	_, _ = w.Write(a)
}

func (s *Service) AgentStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeploymentID string `json:"deployment_id"`
		RuleVersion  string `json:"rule_version"`
		Status       string `json:"status"`
		Error        string `json:"error"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.Status != "success" && req.Status != "failed" {
		httpx.Fail(w, r, httpx.BadRequest("status must be success|failed"))
		return
	}
	aid := s.AgentID(r)
	if len(req.Error) > 4000 {
		req.Error = req.Error[:4000]
	}
	ctx := r.Context()
	if req.DeploymentID != "" {
		_, _ = s.DB.Exec(ctx, `UPDATE deployment_targets SET status=$3,error=$4,updated_at=now() WHERE deployment_id::text=$1 AND agent_id=$2`, req.DeploymentID, aid, req.Status, req.Error)
		_, _ = s.DB.Exec(ctx, `UPDATE rule_deployments d SET success_agents=(SELECT count(*) FROM deployment_targets WHERE deployment_id=d.id AND status='success'),
			failed_agents=(SELECT count(*) FROM deployment_targets WHERE deployment_id=d.id AND status='failed') WHERE id::text=$1`, req.DeploymentID)
		_, _ = s.DB.Exec(ctx, `UPDATE rule_deployments SET status='completed',finished_at=now() WHERE id::text=$1 AND status='running' AND success_agents+failed_agents>=total_agents`, req.DeploymentID)
	}
	if req.Status == "success" {
		_, _ = s.DB.Exec(ctx, `UPDATE agents SET rule_version=$2 WHERE id=$1`, aid, req.RuleVersion)
	}
	httpx.JSON(w, 200, map[string]string{"result": "ok"})
}
