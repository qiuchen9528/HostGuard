package runner

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"
)

func TestCheckTask(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	exp := now.Add(10 * time.Minute).Unix()
	p := []byte(`{"path":"/bin/ls"}`)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, taskPayload("t1", "a1", "hash_file", p, exp)))
	if err := checkTask(pub, "a1", "t1", "a1", "hash_file", p, exp, sig, now); err != nil {
		t.Fatal(err)
	}
	if checkTask(pub, "a1", "t1", "a1", "hash_file", []byte(`{"path":"/etc/x"}`), exp, sig, now) == nil {
		t.Fatal("tampered params accepted")
	}
	if checkTask(pub, "a2", "t1", "a1", "hash_file", p, exp, sig, now) == nil {
		t.Fatal("other agent accepted")
	}
	if checkTask(pub, "a1", "t1", "a1", "hash_file", p, exp, sig, now.Add(time.Hour)) == nil {
		t.Fatal("expired accepted")
	}
	s := &seenSet{m: map[string]int64{}}
	if !s.add("t1", exp) || s.add("t1", exp) {
		t.Fatal("replay check failed")
	}
}
