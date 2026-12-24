package normalize

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hostguard/hostguard/agent/internal/falco"
)

func UUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func Rank(priority string) int {
	switch strings.ToLower(priority) {
	case "emergency", "alert", "critical":
		return 5
	case "error":
		return 4
	case "warning":
		return 3
	case "notice":
		return 2
	}
	return 1
}

func str(m map[string]interface{}, k string) *string {
	v, ok := m[k]
	if !ok || v == nil {
		return nil
	}
	s := fmt.Sprint(v)
	if s == "" || s == "<NA>" {
		return nil
	}
	return &s
}

func num(m map[string]interface{}, k string) *int64 {
	s := str(m, k)
	if s == nil {
		return nil
	}
	f, err := strconv.ParseFloat(*s, 64)
	if err != nil {
		return nil
	}
	n := int64(f)
	return &n
}

func tag(tags []string, prefix string) string {
	for _, t := range tags {
		if strings.HasPrefix(t, prefix) {
			return strings.TrimPrefix(t, prefix)
		}
	}
	return ""
}

func Event(o *falco.Output, hostname, falcoVersion, ruleVersion string, raw []byte) map[string]any {
	f := o.OutputFields
	if f == nil {
		f = map[string]interface{}{}
	}
	id := o.UUID
	if len(id) != 36 {
		id = UUID()
	}
	t := o.Time
	if t.IsZero() {
		t = time.Now().UTC()
	}
	if hostname == "" {
		hostname = o.Hostname
	}
	cat := tag(o.Tags, "hostguard.category=")
	if cat == "" {
		cat = tag(o.Tags, "hg_")
	}
	src := o.Source
	if src == "" {
		src = "falco"
	}
	var rawObj json.RawMessage
	if json.Valid(raw) {
		rawObj = json.RawMessage(strings.TrimSpace(string(raw)))
	}
	return map[string]any{
		"event_id":      id,
		"event_time":    t.UTC().Format(time.RFC3339Nano),
		"hostname":      hostname,
		"source":        src,
		"falco_version": falcoVersion,
		"rule":          map[string]any{"name": o.Rule, "priority": o.Priority, "category": cat, "version": ruleVersion},
		"process": map[string]any{"name": str(f, "proc.name"), "pid": num(f, "proc.pid"), "ppid": num(f, "proc.ppid"),
			"parent": str(f, "proc.pname"), "exe": str(f, "proc.exepath"), "cmdline": str(f, "proc.cmdline")},
		"user":    map[string]any{"name": str(f, "user.name"), "uid": num(f, "user.uid")},
		"file":    map[string]any{"path": str(f, "fd.name"), "operation": str(f, "evt.type")},
		"network": map[string]any{"protocol": str(f, "fd.l4proto"), "remote_ip": firstS(str(f, "fd.rip"), str(f, "fd.sip")), "remote_port": firstN(num(f, "fd.rport"), num(f, "fd.sport"))},
		"raw":     rawObj,
	}
}

func firstS(a, b *string) *string {
	if a != nil {
		return a
	}
	return b
}

func firstN(a, b *int64) *int64 {
	if a != nil {
		return a
	}
	return b
}
