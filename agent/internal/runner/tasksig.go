package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

func taskPayload(id, agentID, typ string, params []byte, exp int64) []byte {
	h := sha256.Sum256(params)
	return []byte(fmt.Sprintf("hostguard-task-v1|%s|%s|%s|%s|%d", id, agentID, typ, hex.EncodeToString(h[:]), exp))
}

type seenSet struct {
	mu sync.Mutex
	m  map[string]int64
}

var seenTasks = &seenSet{m: map[string]int64{}}

func (s *seenSet) add(id string, exp int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	for k, e := range s.m {
		if e < now {
			delete(s.m, k)
		}
	}
	if _, ok := s.m[id]; ok {
		return false
	}
	s.m[id] = exp
	return true
}

func checkTask(pub ed25519.PublicKey, self, id, agentID, typ string, params []byte, exp int64, sig string, now time.Time) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no signing key")
	}
	if self == "" || agentID != self {
		return errors.New("task not addressed to this agent")
	}
	if exp < now.Unix() || exp > now.Add(time.Hour).Unix() {
		return errors.New("task expired or invalid expiry")
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || !ed25519.Verify(pub, taskPayload(id, agentID, typ, params, exp), raw) {
		return errors.New("bad signature")
	}
	return nil
}

func (r *Runner) verifyTask(ctx context.Context, id, agentID, typ string, params []byte, exp int64, sig string) error {
	if err := r.ensureSignKey(ctx); err != nil {
		return err
	}
	self, _ := os.ReadFile(r.path("state/agent_uuid"))
	if err := checkTask(r.signKey, strings.TrimSpace(string(self)), id, agentID, typ, params, exp, sig, time.Now()); err != nil {
		return err
	}
	if !seenTasks.add(id, exp) {
		return errors.New("replayed task")
	}
	return nil
}
