package falco

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

const DropInPath = "/etc/falco/config.d/hostguard.yaml"

func DropIn(rulesDir, eventsFile string) []byte {
	return []byte(fmt.Sprintf(`# managed by hostguard-agent; do not edit
json_output: true
json_include_output_property: true
json_include_tags_property: true
rule_matching: all
append_output:
  - match:
      source: syscall
    extra_fields:
      - proc.sid
      - proc.vpid
      - proc.apid[2]
      - proc.apid[3]
      - proc.apid[4]
      - proc.aname[2]
      - proc.aname[3]
      - proc.aname[4]
file_output:
  enabled: true
  keep_alive: false
  filename: %s
rules_files:
  - /etc/falco/falco_rules.yaml
  - /etc/falco/falco_rules.local.yaml
  - /etc/falco/rules.d
  - %s
`, eventsFile, rulesDir))
}

func EnsureDropIn(path, rulesDir, eventsFile string) (bool, error) {
	want := DropIn(rulesDir, eventsFile)
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, want) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(eventsFile), 0o755); err != nil {
		return false, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, want, 0o644); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}
