package spool

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Item struct {
	ID      int64
	EventID string
	Rank    int
	Data    json.RawMessage
}

type Spool struct {
	db       *sql.DB
	maxBytes int64
	mu       sync.Mutex
	dropped  int64
}

func Open(path string, maxMB int) (*Spool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS events(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		event_id TEXT UNIQUE NOT NULL,
		rank INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		data BLOB NOT NULL)`)
	if err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return &Spool{db: db, maxBytes: int64(maxMB) * 1024 * 1024}, nil
}

func (s *Spool) Close() error { return s.db.Close() }

func (s *Spool) Dropped() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

func (s *Spool) Put(ctx context.Context, eventID string, rank int, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enforce(ctx, int64(len(data)), rank); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO events(event_id,rank,created_at,data) VALUES(?,?,?,?)`,
		eventID, rank, time.Now().Unix(), data)
	return err
}

func (s *Spool) size(ctx context.Context) int64 {
	var n sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(length(data)),0) FROM events`).Scan(&n)
	return n.Int64
}

func (s *Spool) enforce(ctx context.Context, incoming int64, rank int) error {
	for s.size(ctx)+incoming > s.maxBytes {
		var id int64
		var r int
		err := s.db.QueryRowContext(ctx, `SELECT id,rank FROM events ORDER BY rank ASC, id ASC LIMIT 1`).Scan(&id, &r)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if r >= 4 && rank < 4 {
			s.dropped++
			return ErrFull
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE id=?`, id); err != nil {
			return err
		}
		s.dropped++
	}
	return nil
}

type fullErr struct{}

func (fullErr) Error() string { return "spool full" }

var ErrFull error = fullErr{}

func (s *Spool) Next(ctx context.Context, n int) ([]Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,event_id,rank,data FROM events ORDER BY id ASC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		var d []byte
		if err := rows.Scan(&it.ID, &it.EventID, &it.Rank, &d); err != nil {
			return nil, err
		}
		it.Data = d
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *Spool) Ack(ctx context.Context, items []Item) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, it := range items {
		if _, err := tx.ExecContext(ctx, `DELETE FROM events WHERE id=?`, it.ID); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Spool) Purge(ctx context.Context, retention time.Duration) (int64, error) {
	r, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE created_at < ? AND rank < 4`, time.Now().Add(-retention).Unix())
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func (s *Spool) Stats(ctx context.Context) (count int64, bytes int64) {
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(length(data)),0) FROM events`).Scan(&count, &bytes)
	return
}
