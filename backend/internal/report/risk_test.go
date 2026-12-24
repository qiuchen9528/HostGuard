package report

import (
	"testing"
	"time"
)

func TestAssess(t *testing.T) {
	now := time.Now()
	if h := Assess(nil, now); h.Level != "clean" || h.Score != 0 {
		t.Fatalf("clean: %+v", h)
	}
	low := Assess([]riskAlert{{Severity: "LOW", Category: "custom", Count: 1, Last: now}}, now)
	if low.Level != "low" {
		t.Fatalf("low: %+v", low)
	}
	rs := Assess([]riskAlert{{Severity: "CRITICAL", Category: "reverse_shell", Count: 1, Last: now}}, now)
	if rs.Level != "compromised" || rs.Score < 80 {
		t.Fatalf("rs: %+v", rs)
	}
	combo := Assess([]riskAlert{
		{Severity: "MEDIUM", Category: "persistence", Count: 1, Last: now},
		{Severity: "MEDIUM", Category: "malicious_script", Count: 1, Last: now},
	}, now)
	if combo.Level != "compromised" {
		t.Fatalf("combo: %+v", combo)
	}
	old := Assess([]riskAlert{{Severity: "HIGH", Category: "malicious_process", Count: 1, Last: now.Add(-6 * 24 * time.Hour)}}, now)
	fresh := Assess([]riskAlert{{Severity: "HIGH", Category: "malicious_process", Count: 1, Last: now}}, now)
	if old.Score >= fresh.Score {
		t.Fatalf("decay: old=%d fresh=%d", old.Score, fresh.Score)
	}
}
