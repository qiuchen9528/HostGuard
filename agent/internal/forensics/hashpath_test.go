package forensics

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckHashPath(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "a.bin")
	_ = os.WriteFile(ok, []byte("x"), 0o600)
	if _, err := CheckHashPath(ok); err != nil {
		t.Fatalf("ok path rejected: %v", err)
	}
	link := filepath.Join(dir, "l")
	_ = os.Symlink("/etc/shadow", link)
	for _, p := range []string{"rel/x", "/etc/shadow", link, "/proc/self/environ", filepath.Join(dir, "id_rsa")} {
		if _, err := CheckHashPath(p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}
