package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hostguard/hostguard/backend/internal/config"
	"github.com/hostguard/hostguard/backend/internal/db"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load()
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := db.Migrate(cfg.DatabaseURL); err != nil {
		log.Error("migrate", "err", err)
		os.Exit(1)
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("db", "err", err)
		os.Exit(1)
	}
	defer pool.Close()
	log.Info("worker started")
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		tick(ctx, pool, log)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func tick(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) {
	ret := struct {
		AlertDays int `json:"alert_days"`
	}{180}
	var raw []byte
	if pool.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='retention'`).Scan(&raw) == nil {
		_ = json.Unmarshal(raw, &ret)
	}
	jobs := []struct{ name, sql string }{
		{"expire_allowlist", `UPDATE allowlist_entries SET status='expired',updated_at=now() WHERE status='active' AND expires_at IS NOT NULL AND expires_at<now()`},
		{"expire_sessions", `DELETE FROM sessions WHERE expires_at<now()`},
		{"expire_captchas", `DELETE FROM captchas WHERE expires_at<now()`},
		{"expire_tokens", `UPDATE install_tokens SET revoked=true WHERE NOT revoked AND expires_at<now()`},
		{"offline_agents", `UPDATE agents SET status='offline' WHERE NOT revoked AND status<>'offline' AND (last_seen_at IS NULL OR last_seen_at<now()-interval '600 seconds')`},
		{"stale_deployments", `UPDATE rule_deployments SET status='timeout',finished_at=now() WHERE status='running' AND created_at<now()-interval '24 hours'`},
	}
	jobs = append(jobs, tamperChecks...)
	for _, j := range jobs {
		if tag, err := pool.Exec(ctx, j.sql); err != nil {
			log.Warn("job failed", "job", j.name, "err", err)
		} else if tag.RowsAffected() > 0 {
			log.Info("job", "job", j.name, "rows", tag.RowsAffected())
		}
	}
	if tag, err := pool.Exec(ctx, `DELETE FROM alerts WHERE last_seen_at<now()-make_interval(days=>$1) AND status IN ('resolved','false_positive','ignored')`, ret.AlertDays); err == nil && tag.RowsAffected() > 0 {
		log.Info("retention", "deleted_alerts", tag.RowsAffected())
	}
}

func tamperJob(kind, name, sev, summary, cond string) struct{ name, sql string } {
	return struct{ name, sql string }{"tamper_" + kind, `INSERT INTO alerts(event_id,dedup_key,agent_id,hostname,rule_key,rule_name,category,severity,status,event_time,first_seen_at,last_seen_at,summary,normalized,last_sample)
		SELECT gen_random_uuid()::text,'hostguard.tamper.` + kind + `:'||a.id,a.id,a.hostname,'hostguard.tamper.` + kind + `','` + name + `','agent_health','` + sev + `','new',now(),now(),now(),'` + summary + `',
		jsonb_build_object('rule',jsonb_build_object('name','` + name + `','category','agent_health'),'health',a.health,'last_seen_at',a.last_seen_at),'{}'::jsonb
		FROM agents a WHERE NOT a.revoked AND (` + cond + `)
		AND NOT EXISTS (SELECT 1 FROM alerts x WHERE x.agent_id=a.id AND x.rule_key='hostguard.tamper.` + kind + `' AND x.status IN ('new','investigating'))`}
}

var tamperChecks = []struct{ name, sql string }{
	tamperJob("heartbeat_lost", "HostGuard - Agent 心跳丢失", "HIGH", "超过 10 分钟未收到心跳，Agent 可能被停止、卸载或网络被阻断",
		`a.last_seen_at IS NOT NULL AND a.last_seen_at<now()-interval '600 seconds'`),
	tamperJob("falco_stopped", "HostGuard - Falco 服务未运行", "CRITICAL", "检测引擎 Falco 已停止，主机处于无检测状态",
		`a.last_seen_at>now()-interval '600 seconds' AND COALESCE(a.health->>'falco_service','')<>'running'`),
	tamperJob("rules_unloaded", "HostGuard - 检测规则未加载", "HIGH", "Falco 未加载 HostGuard 规则，规则目录可能被篡改或删除",
		`a.last_seen_at>now()-interval '600 seconds' AND COALESCE(a.health->>'rules_loaded','false')<>'true'`),
	tamperJob("event_drop", "HostGuard - 事件丢弃", "MEDIUM", "Agent 本地缓存已满或事件被丢弃，可能存在检测缺口",
		`COALESCE((a.health->>'dropped_event_count')::bigint,0)>0`),
	tamperJob("clock_skew", "HostGuard - 主机时钟异常", "MEDIUM", "主机时钟偏差超过 5 分钟，可能被篡改以干扰时间线",
		`abs(COALESCE((a.health->>'clock_skew_seconds')::float,0))>300`),
}
