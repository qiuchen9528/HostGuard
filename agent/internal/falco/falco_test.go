package falco

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompat(t *testing.T) {
	cases := []struct {
		k    string
		btf  bool
		want string
	}{
		{"5.15.0-91-generic", true, "full"},
		{"5.15.0-91-generic", false, "partial"},
		{"4.18.0-513.el8.x86_64", false, "partial"},
		{"3.10.0-1160.el7.x86_64", false, "unsupported"},
	}
	for _, c := range cases {
		if got, _ := Compat(c.k, c.btf); got != c.want {
			t.Errorf("%s btf=%v: got %s want %s", c.k, c.btf, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	line := []byte(`{"time":"2025-01-01T00:00:00Z","rule":"Reverse shell","priority":"Critical","output":"x","tags":["hostguard.category=reverse_shell"],"output_fields":{"proc.name":"bash","proc.pid":123}}`)
	o, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if o.Rule != "Reverse shell" || o.Priority != "Critical" {
		t.Fatalf("%+v", o)
	}
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateArgsStockFirst(t *testing.T) {
	dir := t.TempDir()
	stock := filepath.Join(dir, "stock.yaml")
	if err := os.WriteFile(stock, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := validateArgs([]string{stock, filepath.Join(dir, "missing.yaml")}, []string{"/b/one.yaml", "/b/two.yaml"})
	want := []string{"-V", stock, "-V", "/b/one.yaml", "-V", "/b/two.yaml"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}
