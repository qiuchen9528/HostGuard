package rulesync

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Manifest struct {
	Version   string            `json:"version"`
	SHA256    string            `json:"sha256"`
	Files     map[string]string `json:"files"`
	RuleCount int               `json:"rule_count"`
}

type Offer struct {
	DeploymentID string `json:"deployment_id"`
	Version      string `json:"version"`
	Manifest     string `json:"manifest"`
	Signature    string `json:"signature"`
}

func Verify(o Offer, pub ed25519.PublicKey) (*Manifest, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("signing public key missing")
	}
	raw, err := base64.StdEncoding.DecodeString(o.Manifest)
	if err != nil {
		return nil, fmt.Errorf("manifest decode: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(o.Signature)
	if err != nil {
		return nil, fmt.Errorf("signature decode: %w", err)
	}
	if !ed25519.Verify(pub, raw, sig) {
		return nil, errors.New("manifest signature invalid")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.Version != o.Version {
		return nil, errors.New("manifest version mismatch")
	}
	return &m, nil
}

func CheckSHA(archive []byte, want string) error {
	sum := sha256.Sum256(archive)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), want) {
		return errors.New("archive sha256 mismatch")
	}
	return nil
}

func Extract(archive []byte) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := filepath.Base(h.Name)
		if name != h.Name || !strings.HasPrefix(name, "hostguard_") || !strings.HasSuffix(name, ".yaml") {
			return nil, fmt.Errorf("illegal file in bundle: %q", h.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, 8<<20))
		if err != nil {
			return nil, err
		}
		out[name] = b
	}
	return out, nil
}

type Installer struct {
	RulesDir  string
	BackupDir string
	Validate  func(ctx context.Context, files ...string) error
	Restart   func(ctx context.Context) error
}

func (i *Installer) current() ([]string, error) {
	return filepath.Glob(filepath.Join(i.RulesDir, "hostguard_*.yaml"))
}

func (i *Installer) Install(ctx context.Context, files map[string][]byte) error {
	if err := os.MkdirAll(filepath.Dir(i.BackupDir), 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(i.BackupDir), "stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var staged []string
	for n, b := range files {
		p := filepath.Join(stage, n)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return err
		}
		staged = append(staged, p)
	}
	sort.Strings(staged)
	if i.Validate != nil {
		if err := i.Validate(ctx, staged...); err != nil {
			return err
		}
	}
	old, _ := i.current()
	_ = os.RemoveAll(i.BackupDir)
	if err := os.MkdirAll(i.BackupDir, 0o700); err != nil {
		return err
	}
	for _, p := range old {
		if err := moveFile(p, filepath.Join(i.BackupDir, filepath.Base(p))); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(i.RulesDir, 0o755); err != nil {
		return err
	}
	for _, p := range staged {
		if err := moveFile(p, filepath.Join(i.RulesDir, filepath.Base(p))); err != nil {
			return errors.Join(err, i.Restore(ctx))
		}
	}
	if i.Restart != nil {
		if err := i.Restart(ctx); err != nil {
			return errors.Join(fmt.Errorf("falco restart: %w", err), i.Restore(ctx))
		}
	}
	return nil
}

func (i *Installer) Restore(ctx context.Context) error {
	cur, _ := i.current()
	for _, p := range cur {
		_ = os.Remove(p)
	}
	bak, _ := filepath.Glob(filepath.Join(i.BackupDir, "hostguard_*.yaml"))
	for _, p := range bak {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(i.RulesDir, filepath.Base(p)), b, 0o644); err != nil {
			return err
		}
	}
	if i.Restart != nil {
		return i.Restart(ctx)
	}
	return nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, st.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Remove(src)
}
