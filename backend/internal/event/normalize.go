package event

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

type Rule struct {
	Name     string `json:"name"`
	Key      string `json:"key"`
	Priority string `json:"priority"`
	Category string `json:"category"`
	Version  string `json:"version"`
}

type Process struct {
	Name    *string `json:"name"`
	PID     *int64  `json:"pid"`
	PPID    *int64  `json:"ppid"`
	Parent  *string `json:"parent"`
	Exe     *string `json:"exe"`
	Cmdline *string `json:"cmdline"`
}

type User struct {
	Name *string `json:"name"`
	UID  *int64  `json:"uid"`
}

type File struct {
	Path      *string `json:"path"`
	Operation *string `json:"operation"`
}

type Network struct {
	Protocol   *string `json:"protocol"`
	RemoteIP   *string `json:"remote_ip"`
	RemotePort *int64  `json:"remote_port"`
}

type ScriptHit struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Weight   int    `json:"weight"`
	Line     int    `json:"line"`
	Snippet  string `json:"snippet"`
}

type Script struct {
	Path       string      `json:"path"`
	SHA256     string      `json:"sha256"`
	Size       int64       `json:"size"`
	OwnerUID   int64       `json:"owner_uid"`
	Mode       string      `json:"mode"`
	Truncated  bool        `json:"truncated"`
	Hits       []ScriptHit `json:"hits"`
	Categories []string    `json:"categories"`
	Score      int         `json:"score"`
}

type Event struct {
	EventID      string          `json:"event_id"`
	EventTime    time.Time       `json:"event_time"`
	ReceivedAt   time.Time       `json:"received_at"`
	AgentID      string          `json:"agent_id"`
	Hostname     string          `json:"hostname"`
	Source       string          `json:"source"`
	FalcoVersion string          `json:"falco_version"`
	Rule         Rule            `json:"rule"`
	Process      Process         `json:"process"`
	User         User            `json:"user"`
	File         File            `json:"file"`
	Network      Network         `json:"network"`
	Script       *Script         `json:"script,omitempty"`
	Raw          json.RawMessage `json:"raw"`
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

var severityRank = map[string]int{"INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}

func MapPriority(p string) string {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "EMERGENCY", "ALERT", "CRITICAL":
		return "CRITICAL"
	case "ERROR", "HIGH":
		return "HIGH"
	case "WARNING", "MEDIUM":
		return "MEDIUM"
	case "NOTICE", "LOW":
		return "LOW"
	default:
		return "INFO"
	}
}

func SeverityRank(s string) int { return severityRank[strings.ToUpper(s)] }

func (e *Event) Validate(now time.Time) error {
	if !uuidRe.MatchString(e.EventID) {
		return errors.New("invalid event_id")
	}
	if e.Rule.Name == "" {
		return errors.New("rule.name required")
	}
	if e.EventTime.IsZero() {
		return errors.New("event_time required")
	}
	if e.EventTime.After(now.Add(24 * time.Hour)) {
		return errors.New("event_time too far in future")
	}
	if e.Source == "" {
		e.Source = "falco"
	}
	e.Rule.Priority = MapPriority(e.Rule.Priority)
	if e.Rule.Key == "" {
		e.Rule.Key = RuleKey(e.Rule.Name)
	}
	e.sanitizeScript()
	if e.Script != nil && (IsScriptRule(e.Rule.Key) || len(e.Script.Hits) > 0) {
		e.Rule.Priority = AdjustSeverity(e.Rule.Priority, e.Script)
	}
	if e.Rule.Key == "" {
		e.Rule.Key = RuleKey(e.Rule.Name)
	}
	if e.Process.Cmdline != nil {
		c := Redact(*e.Process.Cmdline)
		e.Process.Cmdline = &c
	}
	return nil
}

var nonKey = regexp.MustCompile(`[^a-z0-9]+`)

func RuleKey(name string) string {
	k := strings.Trim(nonKey.ReplaceAllString(strings.ToLower(name), "_"), "_")
	if len(k) > 128 {
		k = k[:128]
	}
	return k
}

var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[=:\s]+)(\S+)`),
	regexp.MustCompile(`(?i)(-p)(\S{3,})`),
	regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic)\s+)(\S+)`),
	regexp.MustCompile(`(://[^:/\s]+:)([^@\s]+)(@)`),
}

func Redact(s string) string {
	for i, re := range secretRes {
		if i == 3 {
			s = re.ReplaceAllString(s, "${1}***${3}")
			continue
		}
		s = re.ReplaceAllString(s, "${1}***")
	}
	if len(s) > 4096 {
		s = s[:4096] + "...[truncated]"
	}
	return s
}

func sv(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func iv(p *int64) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(strings.Repeat(" ", 0) + itoa(*p))
}

func itoa(v int64) string { b, _ := json.Marshal(v); return string(b) }

func (e *Event) NormalizedContext() string {
	return strings.Join([]string{
		sv(e.Process.Exe), sv(e.Process.Parent), sv(e.User.Name),
		sv(e.File.Path), sv(e.File.Operation),
		sv(e.Network.Protocol), sv(e.Network.RemoteIP), iv(e.Network.RemotePort),
	}, "|")
}

func (e *Event) DedupKey() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		e.AgentID, e.Rule.Key, iv(e.Process.PID), e.NormalizedContext(),
	}, "\x1f")))
	return hex.EncodeToString(h[:])
}

type DedupConfig struct {
	WindowSeconds         int  `json:"window_seconds"`
	CriticalWindowSeconds int  `json:"critical_window_seconds"`
	CriticalMerge         bool `json:"critical_merge"`
}

func (c DedupConfig) Window(sev string) (time.Duration, bool) {
	if strings.ToUpper(sev) == "CRITICAL" {
		if !c.CriticalMerge {
			return 0, false
		}
		return time.Duration(c.CriticalWindowSeconds) * time.Second, true
	}
	if c.WindowSeconds <= 0 {
		return 5 * time.Minute, true
	}
	return time.Duration(c.WindowSeconds) * time.Second, true
}

func (e *Event) sanitizeScript() {
	sc := e.Script
	if sc == nil {
		return
	}
	if len(sc.Hits) > 50 {
		sc.Hits = sc.Hits[:50]
	}
	for i := range sc.Hits {
		if len(sc.Hits[i].Snippet) > 200 {
			sc.Hits[i].Snippet = sc.Hits[i].Snippet[:200]
		}
		sc.Hits[i].Snippet = Redact(sc.Hits[i].Snippet)
	}
	if len(sc.Path) > 512 {
		sc.Path = sc.Path[:512]
	}
}

var scriptRules = map[string]bool{
	"hostguard_interpreter_executed_script_from_temp_directory": true,
	"hostguard_script_from_hidden_directory_executed":           true,
	"hostguard_download_piped_to_interpreter":                   true,
	"hostguard_interpreter_encoded_dynamic_execution":           true,
	"hostguard_interpreter_listening_socket":                    true,
}

// IsScriptRule reports whether severity of this rule is decided by script content.
func IsScriptRule(key string) bool { return scriptRules[key] }

// AdjustSeverity re-grades a script-execution event using the scanned script content.
// No script info => unchanged. Scanned script without hits => at most LOW.
// Hits raise to HIGH (score>=8) or CRITICAL (>=2 categories and score>=15), never lowered below the rule priority.
func AdjustSeverity(prio string, sc *Script) string {
	if sc == nil {
		return prio
	}
	if len(sc.Hits) == 0 {
		if SeverityRank(prio) > SeverityRank("LOW") {
			return "LOW"
		}
		return prio
	}
	want := "MEDIUM"
	if sc.Score >= 8 {
		want = "HIGH"
	}
	if len(sc.Categories) >= 2 && sc.Score >= 15 {
		want = "CRITICAL"
	}
	if SeverityRank(want) > SeverityRank(prio) {
		return want
	}
	return prio
}
