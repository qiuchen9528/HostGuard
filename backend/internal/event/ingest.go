package event

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/hostguard/hostguard/backend/internal/httpx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const MaxBatch = 500

type Indexer interface {
	Index(ctx context.Context, events []Event) error
}

type Matcher interface {
	Match(ctx context.Context, e *Event) (bool, error)
}

type Notifier interface {
	Notify(ctx context.Context, alertID string, e *Event)
}

type Service struct {
	DB      *pgxpool.Pool
	ES      Indexer
	Allow   Matcher
	Notify  Notifier
	AgentID func(context.Context) string
	Now     func() time.Time
	TagIOC  func(ctx context.Context, alertID string, e *Event)
	Maint   *Maintenance
}

type BatchResult struct {
	Accepted   int      `json:"accepted"`
	Duplicates int      `json:"duplicates"`
	Suppressed int      `json:"suppressed"`
	Rejected   []string `json:"rejected"`
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) dedupConfig(ctx context.Context) DedupConfig {
	c := DedupConfig{WindowSeconds: 300, CriticalWindowSeconds: 60, CriticalMerge: true}
	var raw []byte
	if err := s.DB.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='dedup'`).Scan(&raw); err == nil {
		_ = json.Unmarshal(raw, &c)
	}
	return c
}

func (s *Service) Batch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Events []Event `json:"events"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, httpx.BadRequest(err.Error()))
		return
	}
	if len(req.Events) == 0 || len(req.Events) > MaxBatch {
		httpx.Fail(w, r, httpx.BadRequest("events must contain 1-500 items"))
		return
	}
	res, err := s.Ingest(r.Context(), s.AgentID(r.Context()), req.Events)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, res)
}

func (s *Service) Ingest(ctx context.Context, agentID string, events []Event) (*BatchResult, error) {
	res := &BatchResult{Rejected: []string{}}
	var hostname, falcoVer string
	if err := s.DB.QueryRow(ctx, `SELECT hostname, coalesce(falco_version,'') FROM agents WHERE id=$1`, agentID).Scan(&hostname, &falcoVer); err != nil {
		return nil, httpx.ErrUnauthorized
	}
	cfg := s.dedupConfig(ctx)
	now := s.now()
	var indexed []Event
	for i := range events {
		e := &events[i]
		if err := e.Validate(now); err != nil {
			res.Rejected = append(res.Rejected, e.EventID+": "+err.Error())
			continue
		}
		e.AgentID, e.Hostname, e.ReceivedAt = agentID, hostname, now
		if e.FalcoVersion == "" {
			e.FalcoVersion = falcoVer
		}
		if s.Maint != nil {
			if _, ok := s.Maint.Active(ctx, agentID, e, now); ok {
				res.Suppressed++
				continue
			}
		}
		if s.Allow != nil {
			if ok, _ := s.Allow.Match(ctx, e); ok {
				res.Suppressed++
				continue
			}
		}
		alertID, dup, isNew, err := s.store(ctx, e, cfg)
		if err == nil && !dup && s.TagIOC != nil {
			s.TagIOC(ctx, alertID, e)
		}
		if err != nil {
			return nil, err
		}
		if dup {
			res.Duplicates++
			continue
		}
		res.Accepted++
		indexed = append(indexed, *e)
		if isNew && s.Notify != nil {
			s.Notify.Notify(ctx, alertID, e)
		}
	}
	httpx.M.Add("hostguard_events_accepted_total", float64(res.Accepted))
	httpx.M.Add("hostguard_events_duplicate_total", float64(res.Duplicates))
	httpx.M.Add("hostguard_events_suppressed_total", float64(res.Suppressed))
	if s.ES != nil && len(indexed) > 0 {
		if err := s.ES.Index(ctx, indexed); err != nil {
			httpx.M.Add("hostguard_es_index_errors_total", 1)
		}
	}
	return res, nil
}

func (s *Service) store(ctx context.Context, e *Event, cfg DedupConfig) (alertID string, dup, isNew bool, err error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback(ctx)
	var existing string
	err = tx.QueryRow(ctx, `SELECT alert_id FROM alert_events WHERE event_id=$1`, e.EventID).Scan(&existing)
	if err == nil {
		return existing, true, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return
	}
	key := e.DedupKey()
	sample, _ := json.Marshal(e)
	if win, ok := cfg.Window(e.Rule.Priority); ok {
		err = tx.QueryRow(ctx, `UPDATE alerts SET occurrence_count=occurrence_count+1,
			last_seen_at=greatest(last_seen_at,$2), first_seen_at=least(first_seen_at,$2), last_sample=$3, updated_at=now()
			WHERE id=(SELECT id FROM alerts WHERE dedup_key=$1 AND status IN ('new','investigating')
			  AND last_seen_at >= $2::timestamptz - $4::interval ORDER BY last_seen_at DESC LIMIT 1 FOR UPDATE)
			RETURNING id`, key, e.EventTime, sample, win.String()).Scan(&alertID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return
		}
	}
	if alertID == "" {
		isNew = true
		summary := e.Rule.Name
		if e.Process.Name != nil {
			summary += " (" + *e.Process.Name + ")"
		}
		err = tx.QueryRow(ctx, `INSERT INTO alerts(event_id,dedup_key,agent_id,hostname,rule_key,rule_name,rule_version,category,severity,status,
			event_time,first_seen_at,last_seen_at,occurrence_count,process_name,parent_process,user_name,cmdline,remote_ip,remote_port,summary,normalized,last_sample,es_document_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'new',$10,$10,$10,1,$11,$12,$13,$14,$15,$16,$17,$18,$18,$1) RETURNING id`,
			e.EventID, key, e.AgentID, e.Hostname, e.Rule.Key, e.Rule.Name, e.Rule.Version, nzs(e.Rule.Category, "unknown"), e.Rule.Priority,
			e.EventTime, e.Process.Name, e.Process.Parent, e.User.Name, e.Process.Cmdline, e.Network.RemoteIP, e.Network.RemotePort, summary, sample).Scan(&alertID)
		if err != nil {
			return
		}
		if _, err = tx.Exec(ctx, `UPDATE alerts a SET is_novel = NOT EXISTS(SELECT 1 FROM alerts b WHERE b.group_key=a.group_key AND b.id<>a.id) WHERE a.id=$1`, alertID); err != nil {
			return
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO alert_events(event_id,alert_id) VALUES($1,$2)`, e.EventID, alertID); err != nil {
		return
	}
	err = tx.Commit(ctx)
	return
}

func nzs(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
