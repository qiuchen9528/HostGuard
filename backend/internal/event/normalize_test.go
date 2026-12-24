package event

import (
	"strings"
	"testing"
	"time"
)

func sp(s string) *string { return &s }
func ip(v int64) *int64   { return &v }

func base() Event {
	return Event{
		EventID:   "0b6f3c1e-6a2b-4c7d-9e1f-123456789abc",
		EventTime: time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC),
		AgentID:   "a1",
		Rule:      Rule{Name: "HostGuard - Web Server Spawned Shell", Priority: "Critical"},
		Process:   Process{Name: sp("bash"), PID: ip(1234), Parent: sp("php-fpm"), Exe: sp("/usr/bin/bash")},
		User:      User{Name: sp("www-data"), UID: ip(33)},
	}
}

func TestMapPriority(t *testing.T) {
	cases := map[string]string{"Emergency": "CRITICAL", "Alert": "CRITICAL", "Critical": "CRITICAL", "Error": "HIGH", "Warning": "MEDIUM", "Notice": "LOW", "Informational": "INFO", "Debug": "INFO", "": "INFO"}
	for in, want := range cases {
		if got := MapPriority(in); got != want {
			t.Errorf("MapPriority(%q)=%s want %s", in, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	e := base()
	if err := e.Validate(now); err != nil {
		t.Fatal(err)
	}
	if e.Rule.Priority != "CRITICAL" || e.Rule.Key != "hostguard_web_server_spawned_shell" || e.Source != "falco" {
		t.Fatalf("unexpected %+v", e.Rule)
	}
	bad := base()
	bad.EventID = "x"
	if bad.Validate(now) == nil {
		t.Fatal("expected invalid event_id")
	}
	fut := base()
	fut.EventTime = now.Add(48 * time.Hour)
	if fut.Validate(now) == nil {
		t.Fatal("expected future error")
	}
}

func TestRedact(t *testing.T) {
	in := "mysql -uroot -pS3cret! --password=abc token=xyz curl https://u:pw@h/x"
	out := Redact(in)
	for _, leak := range []string{"S3cret!", "abc", "xyz", ":pw@"} {
		if strings.Contains(out, leak) {
			t.Errorf("leak %q in %q", leak, out)
		}
	}
}

func TestDedupKey(t *testing.T) {
	a, b := base(), base()
	if a.DedupKey() != b.DedupKey() {
		t.Fatal("same context should match")
	}
	b.Process.PID = ip(999)
	if a.DedupKey() == b.DedupKey() {
		t.Fatal("different pid must differ")
	}
	c := base()
	c.AgentID = "a2"
	if a.DedupKey() == c.DedupKey() {
		t.Fatal("different host must differ")
	}
	d := base()
	d.Network.RemoteIP = sp("1.2.3.4")
	if a.DedupKey() == d.DedupKey() {
		t.Fatal("different network ctx must differ")
	}
}

func TestDedupWindow(t *testing.T) {
	c := DedupConfig{WindowSeconds: 300, CriticalWindowSeconds: 60, CriticalMerge: true}
	if w, ok := c.Window("HIGH"); !ok || w != 5*time.Minute {
		t.Fatal(w)
	}
	if w, ok := c.Window("CRITICAL"); !ok || w != time.Minute {
		t.Fatal(w)
	}
	c.CriticalMerge = false
	if _, ok := c.Window("CRITICAL"); ok {
		t.Fatal("critical should not merge")
	}
}

func TestAdjustSeverity(t *testing.T) {
	clean := &Script{Path: "/tmp/a.py", SHA256: "x"}
	if g := AdjustSeverity("MEDIUM", clean); g != "LOW" {
		t.Fatalf("clean script: %s", g)
	}
	if g := AdjustSeverity("MEDIUM", nil); g != "MEDIUM" {
		t.Fatalf("no script info must not change: %s", g)
	}
	rev := &Script{Hits: []ScriptHit{{ID: "revshell.dev_tcp", Category: "reverse_shell", Weight: 10}}, Categories: []string{"reverse_shell"}, Score: 10}
	if g := AdjustSeverity("MEDIUM", rev); g != "HIGH" {
		t.Fatalf("reverse shell: %s", g)
	}
	multi := &Script{Hits: []ScriptHit{{Weight: 10}, {Weight: 8}}, Categories: []string{"reverse_shell", "persistence"}, Score: 18}
	if g := AdjustSeverity("MEDIUM", multi); g != "CRITICAL" {
		t.Fatalf("multi: %s", g)
	}
	if g := AdjustSeverity("CRITICAL", rev); g != "CRITICAL" {
		t.Fatalf("never lowered when hits: %s", g)
	}
}

func TestScriptRuleOnly(t *testing.T) {
	clean := &Script{Path: "/tmp/a.py", SHA256: "x"}
	e := Event{EventID: "00000000-0000-4000-8000-000000000001", EventTime: time.Now(), Rule: Rule{Name: "HostGuard - Interpreter Executed Script From Temp Directory", Priority: "WARNING"}, Script: clean}
	if err := e.Validate(time.Now()); err != nil || e.Rule.Priority != "LOW" {
		t.Fatalf("%v %s", err, e.Rule.Priority)
	}
	f := Event{EventID: "9e0c2a9d-7921-4a96-ae0e-9c1124f2dc02", EventTime: time.Now(), Rule: Rule{Name: "HostGuard - Shell Dev TCP Redirection", Priority: "CRITICAL"}, Script: clean}
	if err := f.Validate(time.Now()); err != nil || f.Rule.Priority != "CRITICAL" {
		t.Fatalf("%v %s", err, f.Rule.Priority)
	}
}
