package allowlist

import (
	"testing"

	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/event"
)

func sp(s string) *string { return &s }

func TestMatches(t *testing.T) {
	ev := &event.Event{AgentID: "a1", Hostname: "web01"}
	ev.Rule.Key = "reverse_shell"
	ev.Process.Name = sp("bash")
	ev.Process.Cmdline = sp("bash -i")
	cases := []struct {
		e    Entry
		tags []string
		want bool
	}{
		{Entry{Type: "process", Value: []string{"bash"}, Scope: Scope{Global: true}}, nil, true},
		{Entry{Type: "process", Value: []string{"ba*"}, Scope: Scope{AgentIDs: []string{"a1"}}}, nil, true},
		{Entry{Type: "process", Value: []string{"bash"}, Scope: Scope{AgentIDs: []string{"a2"}}}, nil, false},
		{Entry{Type: "process", Value: []string{"bash"}, Scope: Scope{Tags: []string{"prod"}}}, []string{"prod"}, true},
		{Entry{Type: "process", RuleKey: sp("other"), Value: []string{"bash"}, Scope: Scope{Global: true}}, nil, false},
		{Entry{Type: "cmdline", Value: []string{"bash -i"}, Scope: Scope{Global: true}}, nil, true},
		{Entry{Type: "remote_ip", Value: []string{"1.2.3.4"}, Scope: Scope{Global: true}}, nil, false},
		{Entry{Type: "host", Value: []string{"web*"}, Scope: Scope{Global: true}}, nil, true},
	}
	for i, c := range cases {
		if got := Matches(c.e, ev, c.tags); got != c.want {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

func TestGlobMatchesAcrossPathSeparators(t *testing.T) {
	if !matchValue([]string{"/var/lib/docker/overlay2/*/diff"}, "/var/lib/docker/overlay2/0123456789abcdef/diff") {
		t.Fatal("overlay2 wildcard should match a layer id")
	}
	if !matchValue([]string{"bash -c exec 3<>/dev/tcp/127.0.0.1/*"}, "bash -c exec 3<>/dev/tcp/127.0.0.1/13000 2>/dev/null") {
		t.Fatal("command wildcard should match remaining arguments")
	}
	if matchValue([]string{"/var/lib/docker/overlay2/*/diff"}, "/var/lib/docker/overlay2x/0123456789abcdef/diff") {
		t.Fatal("glob should not match a different root path")
	}
}

func TestIsSuperAdmin(t *testing.T) {
	if isSuperAdmin(nil) {
		t.Fatal("nil user must not be super demo-admin")
	}
	if isSuperAdmin(&auth.User{Roles: []string{"security_admin"}}) {
		t.Fatal("security_admin must not bypass self-approval")
	}
	if !isSuperAdmin(&auth.User{Roles: []string{"security_operator", "super_admin"}}) {
		t.Fatal("super_admin must bypass self-approval")
	}
}
