package agent

import "time"

type Thresholds struct {
	Online  time.Duration
	Offline time.Duration
}

type Health struct {
	FalcoService     string `json:"falco_service"`
	FalcoVersion     string `json:"falco_version"`
	DriverType       string `json:"driver_type"`
	DriverStatus     string `json:"driver_status"`
	EventSource      string `json:"event_source_status"`
	RulesLoaded      bool   `json:"rules_loaded"`
	RuleVersion      string `json:"rule_version"`
	RuleError        string `json:"rule_error"`
	CompatLevel      string `json:"compat_level"`
	CompatReason     string `json:"compat_reason"`
	SpoolBytes       int64  `json:"local_spool_size"`
	PendingEvents    int64  `json:"pending_event_count"`
	DroppedEvents    int64  `json:"dropped_event_count"`
	UploadFailures   int64  `json:"upload_failure_count"`
	FalcoRestarts    int    `json:"falco_restarts"`
	ClockSkewSeconds int64  `json:"clock_skew_seconds"`
	LastEventTime    string `json:"last_event_time"`
}

func ComputeStatus(lastSeen *time.Time, now time.Time, h Health, th Thresholds) (status, detection string) {
	detection = DetectionStatus(h)
	if h.CompatLevel == "unsupported" {
		detection = "disabled"
	}
	if lastSeen == nil {
		return "offline", detection
	}
	age := now.Sub(*lastSeen)
	switch {
	case age > th.Offline:
		return "offline", detection
	case age > th.Online:
		return "suspect_offline", detection
	}
	if h.CompatLevel == "unsupported" || h.DriverStatus == "unsupported" {
		return "unsupported", "disabled"
	}
	if detection != "active" {
		return "degraded", detection
	}
	return "online", detection
}

func DetectionStatus(h Health) string {
	if (h.FalcoService != "active" && h.FalcoService != "running") || h.DriverStatus == "unsupported" || h.DriverStatus == "failed" {
		if h.FalcoService == "" && h.DriverStatus == "" {
			return "disabled"
		}
		if h.DriverStatus == "unsupported" {
			return "disabled"
		}
		return "degraded"
	}
	if h.EventSource != "ok" || !h.RulesLoaded {
		return "degraded"
	}
	return "active"
}
