package auth

import (
	"testing"
	"time"
)

func TestTOTPRFC6238(t *testing.T) {
	sec := b32.EncodeToString([]byte("12345678901234567890"))
	c, err := totpAt(sec, 59/30)
	if err != nil || c != "287082" {
		t.Fatalf("got %s %v", c, err)
	}
	now := time.Unix(59, 0)
	st, ok := verifyTOTP(sec, "287082", 0, now)
	if !ok {
		t.Fatal("should verify")
	}
	if _, ok := verifyTOTP(sec, "287082", st, now); ok {
		t.Fatal("replay accepted")
	}
}
