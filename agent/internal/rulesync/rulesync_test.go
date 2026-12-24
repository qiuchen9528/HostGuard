package rulesync

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"testing"
)

func mkArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestVerifyAndExtract(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ar := mkArchive(t, map[string]string{"hostguard_a.yaml": "- rule: a\n"})
	sum := sha256.Sum256(ar)
	m, _ := json.Marshal(Manifest{Version: "v1", SHA256: hex.EncodeToString(sum[:]), Files: map[string]string{"hostguard_a.yaml": ""}, RuleCount: 1})
	o := Offer{Version: "v1", Manifest: base64.StdEncoding.EncodeToString(m), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m))}
	man, err := Verify(o, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSHA(ar, man.SHA256); err != nil {
		t.Fatal(err)
	}
	if err := CheckSHA(append(ar, 0), man.SHA256); err == nil {
		t.Fatal("tampered archive accepted")
	}
	files, err := Extract(ar)
	if err != nil || len(files) != 1 {
		t.Fatal(err, files)
	}
	o.Version = "v2"
	if _, err := Verify(o, pub); err == nil {
		t.Fatal("version mismatch accepted")
	}
	o.Version = "v1"
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(o, pub2); err == nil {
		t.Fatal("bad signature accepted")
	}
}

func TestExtractRejectsTraversal(t *testing.T) {
	for _, n := range []string{"../hostguard_x.yaml", "sub/hostguard_x.yaml", "evil.yaml"} {
		if _, err := Extract(mkArchive(t, map[string]string{n: "x"})); err == nil {
			t.Fatalf("accepted %s", n)
		}
	}
}

func TestInstallValidatesInSortedOrder(t *testing.T) {
	dir := t.TempDir()
	var got []string
	in := &Installer{
		RulesDir:  dir + "/rules",
		BackupDir: dir + "/backups/rules",
		Validate: func(_ context.Context, files ...string) error {
			for _, f := range files {
				got = append(got, filepath.Base(f))
			}
			return nil
		},
	}
	files := map[string][]byte{}
	for _, n := range []string{"hostguard_profile_ubuntu.yaml", "hostguard_common_shell.yaml", "hostguard_exceptions_baseline.yaml", "hostguard_common_persistence.yaml"} {
		files[n] = []byte("- list: x\n  items: []\n")
	}
	if err := in.Install(context.Background(), files); err != nil {
		t.Fatal(err)
	}
	if !sort.StringsAreSorted(got) || len(got) != 4 {
		t.Fatalf("validate order not sorted: %v", got)
	}
}
