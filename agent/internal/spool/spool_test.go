package spool

import (
	"context"
	"path/filepath"
	"testing"
)

func TestPutNextAck(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "s.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, id := range []string{"a", "b", "c"} {
		if err := s.Put(ctx, id, i+1, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(ctx, "a", 1, []byte(`{}`)); err != nil {
		t.Fatal("duplicate put should be idempotent:", err)
	}
	items, err := s.Next(ctx, 10)
	if err != nil || len(items) != 3 {
		t.Fatal(err, len(items))
	}
	if err := s.Ack(ctx, items[:2]); err != nil {
		t.Fatal(err)
	}
	n, _ := s.Stats(ctx)
	if n != 1 {
		t.Fatalf("want 1 left, got %d", n)
	}
}
