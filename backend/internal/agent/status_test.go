package agent

import (
	"testing"
	"time"
)

func TestComputeStatus(t *testing.T) {
	th := Thresholds{Online: 2 * time.Minute, Offline: 10 * time.Minute}
	now := time.Now()
	ok := Health{FalcoService: "active", DriverStatus: "ok", EventSource: "ok", RulesLoaded: true, CompatLevel: "tier1"}
	at := func(d time.Duration) *time.Time { x := now.Add(-d); return &x }
	cases := []struct {
		name    string
		seen    *time.Time
		h       Health
		st, det string
	}{
		{"online", at(30 * time.Second), ok, "online", "active"},
		{"suspect", at(5 * time.Minute), ok, "suspect_offline", "active"},
		{"offline", at(11 * time.Minute), ok, "offline", "active"},
		{"never", nil, ok, "offline", "active"},
		{"falco stopped", at(10 * time.Second), Health{FalcoService: "inactive", DriverStatus: "ok", CompatLevel: "tier1"}, "degraded", "degraded"},
		{"no events", at(10 * time.Second), Health{FalcoService: "active", DriverStatus: "ok", EventSource: "failed", RulesLoaded: true}, "degraded", "degraded"},
		{"unsupported", at(10 * time.Second), Health{CompatLevel: "unsupported", DriverStatus: "unsupported"}, "unsupported", "disabled"},
	}
	for _, c := range cases {
		st, det := ComputeStatus(c.seen, now, c.h, th)
		if st != c.st || det != c.det {
			t.Errorf("%s: got %s/%s want %s/%s", c.name, st, det, c.st, c.det)
		}
	}
}

func TestDetectionStatusRunningAlias(t *testing.T) {
	h := Health{FalcoService: "running", DriverStatus: "loaded", EventSource: "ok", RulesLoaded: true}
	if got := DetectionStatus(h); got != "active" {
		t.Fatalf("want active, got %s", got)
	}
}
