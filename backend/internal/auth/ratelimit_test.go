package auth

import (
	"testing"
	"time"
)

func TestIPLimiter(t *testing.T) {
	l := newIPLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.allow("1.1.1.1") {
			t.Fatalf("hit %d denied", i)
		}
	}
	if l.allow("1.1.1.1") {
		t.Fatal("4th hit allowed")
	}
	if !l.allow("2.2.2.2") {
		t.Fatal("other ip denied")
	}
}
