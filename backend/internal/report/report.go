package report

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hostguard/hostguard/backend/internal/httpx"
)

type Service struct {
	DB *pgxpool.Pool
}

func (s *Service) groupCount(r *http.Request, q string, args ...any) []map[string]any {
	out := []map[string]any{}
	rows, err := s.DB.Query(r.Context(), q, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int64
		if rows.Scan(&k, &n) == nil {
			out = append(out, map[string]any{"key": k, "count": n})
		}
	}
	return out
}

func (s *Service) Overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rng := r.URL.Query().Get("range")
	interval, bucket := "7 days", "day"
	switch rng {
	case "24h":
		interval, bucket = "24 hours", "hour"
	case "30d":
		interval = "30 days"
	default:
		rng = "7d"
	}
	var total, online, offline, degraded, alerts24, open, critical int64
	_ = s.DB.QueryRow(ctx, `SELECT count(*),
		count(*) FILTER (WHERE last_seen_at>now()-interval '120 seconds'),
		count(*) FILTER (WHERE last_seen_at IS NULL OR last_seen_at<now()-interval '600 seconds'),
		count(*) FILTER (WHERE detection_status<>'active')
		FROM agents WHERE NOT revoked`).Scan(&total, &online, &offline, &degraded)
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE last_seen_at>now()-interval '24 hours'),
		count(*) FILTER (WHERE status IN ('new','investigating')),
		count(*) FILTER (WHERE status IN ('new','investigating') AND severity='CRITICAL') FROM alerts`).Scan(&alerts24, &open, &critical)

	var hOK, hDriver, hRules, hOffline, hNoEvents int64
	_ = s.DB.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE last_seen_at>now()-interval '600 seconds' AND detection_status='active'),
		count(*) FILTER (WHERE last_seen_at>now()-interval '600 seconds' AND COALESCE(driver_status,'') NOT IN ('loaded','')),
		count(*) FILTER (WHERE last_seen_at>now()-interval '600 seconds' AND COALESCE((health->>'rules_loaded')::boolean,false)=false),
		count(*) FILTER (WHERE last_seen_at IS NULL OR last_seen_at<now()-interval '600 seconds'),
		count(*) FILTER (WHERE last_seen_at>now()-interval '600 seconds' AND (health->>'last_event_time' IS NULL OR health->>'last_event_time'='' OR (health->>'last_event_time')::timestamptz<now()-interval '24 hours'))
		FROM agents WHERE NOT revoked`).Scan(&hOK, &hDriver, &hRules, &hOffline, &hNoEvents)

	if !safeInterval[interval] || !safeBucket[bucket] {
		httpx.Fail(w, r, httpx.BadRequest("invalid range"))
		return
	}
	since := "now()-interval '" + interval + "'"
	trendSev := []map[string]any{}
	if rows, err := s.DB.Query(ctx, `SELECT to_char(date_trunc('`+bucket+`',first_seen_at),'YYYY-MM-DD"T"HH24:00:00"Z"'),severity,count(*) FROM alerts WHERE first_seen_at>`+since+` GROUP BY 1,2 ORDER BY 1`); err == nil {
		for rows.Next() {
			var t, sev string
			var n int64
			if rows.Scan(&t, &sev, &n) == nil {
				trendSev = append(trendSev, map[string]any{"time": t, "severity": sev, "count": n})
			}
		}
		rows.Close()
	}
	hosts := []map[string]any{}
	if rows, err := s.DB.Query(ctx, `SELECT al.hostname, COALESCE(max(ag.primary_ip),''), COALESCE(max(al.agent_id::text),''), count(*), count(*) FILTER (WHERE al.severity='CRITICAL')
		FROM alerts al LEFT JOIN agents ag ON ag.id=al.agent_id WHERE al.last_seen_at>`+since+` GROUP BY 1 ORDER BY 4 DESC LIMIT 10`); err == nil {
		for rows.Next() {
			var h, ip, id string
			var n, c int64
			if rows.Scan(&h, &ip, &id, &n, &c) == nil {
				hosts = append(hosts, map[string]any{"hostname": h, "ip": ip, "agent_id": id, "count": n, "critical": c})
			}
		}
		rows.Close()
	}
	rulesD := []map[string]any{}
	if rows, err := s.DB.Query(ctx, `SELECT rule_name, max(rule_key), max(category), max(severity), count(*) FROM alerts WHERE last_seen_at>`+since+` GROUP BY 1 ORDER BY 5 DESC LIMIT 10`); err == nil {
		for rows.Next() {
			var n, k, c, sev string
			var cnt int64
			if rows.Scan(&n, &k, &c, &sev, &cnt) == nil {
				rulesD = append(rulesD, map[string]any{"rule_name": n, "rule_key": k, "category": c, "severity": sev, "count": cnt})
			}
		}
		rows.Close()
	}
	fv := []map[string]any{}
	if rows, err := s.DB.Query(ctx, `SELECT COALESCE(NULLIF(falco_version,''),'unknown'), count(*), count(*) FILTER (WHERE detection_status<>'active') FROM agents WHERE NOT revoked GROUP BY 1 ORDER BY 2 DESC`); err == nil {
		for rows.Next() {
			var v string
			var n, bad int64
			if rows.Scan(&v, &n, &bad) == nil {
				fv = append(fv, map[string]any{"version": v, "count": n, "abnormal": bad})
			}
		}
		rows.Close()
	}

	httpx.JSON(w, 200, map[string]any{
		"range":                 rng,
		"trend_bucket":          bucket,
		"generated_at":          time.Now().UTC(),
		"agents":                map[string]int64{"total": total, "online": online, "offline": offline, "detection_degraded": degraded},
		"alerts":                map[string]int64{"last_24h": alerts24, "open": open, "open_critical": critical},
		"health":                map[string]int64{"falco_ok": hOK, "driver_abnormal": hDriver, "rules_failed": hRules, "agent_offline": hOffline, "no_events_24h": hNoEvents},
		"by_severity":           s.groupCount(r, `SELECT severity,count(*) FROM alerts WHERE last_seen_at>`+since+` GROUP BY 1 ORDER BY 2 DESC`),
		"by_category":           s.groupCount(r, `SELECT category,count(*) FROM alerts WHERE last_seen_at>`+since+` GROUP BY 1 ORDER BY 2 DESC`),
		"top_hosts":             s.groupCount(r, `SELECT hostname,count(*) FROM alerts WHERE last_seen_at>`+since+` GROUP BY 1 ORDER BY 2 DESC LIMIT 10`),
		"top_rules":             s.groupCount(r, `SELECT rule_name,count(*) FROM alerts WHERE last_seen_at>`+since+` GROUP BY 1 ORDER BY 2 DESC LIMIT 10`),
		"trend":                 s.groupCount(r, `SELECT to_char(date_trunc('`+bucket+`',first_seen_at),'YYYY-MM-DD"T"HH24:00:00"Z"'),count(*) FROM alerts WHERE first_seen_at>`+since+` GROUP BY 1 ORDER BY 1`),
		"trend_by_severity":     trendSev,
		"top_hosts_detail":      hosts,
		"top_rules_detail":      rulesD,
		"falco_versions":        s.groupCount(r, `SELECT COALESCE(NULLIF(falco_version,''),'unknown'),count(*) FROM agents WHERE NOT revoked GROUP BY 1 ORDER BY 2 DESC`),
		"falco_versions_detail": fv,
	})
}

func (s *Service) Alerts(w http.ResponseWriter, r *http.Request) {
	to := time.Now().UTC()
	from := to.Add(-7 * 24 * time.Hour)
	if t, err := time.Parse(time.RFC3339, r.URL.Query().Get("from")); err == nil {
		from = t
	}
	if t, err := time.Parse(time.RFC3339, r.URL.Query().Get("to")); err == nil {
		to = t
	}
	var total, fp, resolved int64
	var mttr *float64
	_ = s.DB.QueryRow(r.Context(), `SELECT count(*), count(*) FILTER (WHERE status='false_positive'), count(*) FILTER (WHERE status='resolved'),
		avg(extract(epoch FROM updated_at-first_seen_at)) FILTER (WHERE status IN ('resolved','false_positive'))
		FROM alerts WHERE first_seen_at BETWEEN $1 AND $2`, from, to).Scan(&total, &fp, &resolved, &mttr)
	httpx.JSON(w, 200, map[string]any{
		"from": from, "to": to, "total": total, "false_positive": fp, "resolved": resolved, "mean_time_to_close_seconds": mttr,
		"by_severity": s.groupCount(r, `SELECT severity,count(*) FROM alerts WHERE first_seen_at BETWEEN $1 AND $2 GROUP BY 1 ORDER BY 2 DESC`, from, to),
		"by_category": s.groupCount(r, `SELECT category,count(*) FROM alerts WHERE first_seen_at BETWEEN $1 AND $2 GROUP BY 1 ORDER BY 2 DESC`, from, to),
		"by_status":   s.groupCount(r, `SELECT status,count(*) FROM alerts WHERE first_seen_at BETWEEN $1 AND $2 GROUP BY 1 ORDER BY 2 DESC`, from, to),
		"top_rules":   s.groupCount(r, `SELECT rule_name,count(*) FROM alerts WHERE first_seen_at BETWEEN $1 AND $2 GROUP BY 1 ORDER BY 2 DESC LIMIT 20`, from, to),
		"daily":       s.groupCount(r, `SELECT to_char(date_trunc('day',first_seen_at),'YYYY-MM-DD'),count(*) FROM alerts WHERE first_seen_at BETWEEN $1 AND $2 GROUP BY 1 ORDER BY 1`, from, to),
	})
}

var safeInterval = map[string]bool{"1 hour": true, "24 hours": true, "7 days": true, "30 days": true, "90 days": true}
var safeBucket = map[string]bool{"minute": true, "hour": true, "day": true, "week": true}
