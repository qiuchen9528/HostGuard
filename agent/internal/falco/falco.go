package falco

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type Status struct {
	Service      string `json:"falco_service"`
	Version      string `json:"falco_version"`
	DriverType   string `json:"driver_type"`
	DriverStatus string `json:"driver_status"`
	EventSource  string `json:"event_source_status"`
	CompatLevel  string `json:"compat_level"`
	CompatReason string `json:"compat_reason"`
}

var verRe = regexp.MustCompile(`(?i)falco version:\s*([0-9][0-9A-Za-z.\-+]*)`)

func ParseVersion(out string) string {
	if m := verRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func ServiceUnits(base string) []string {
	return []string{base + "-modern-bpf", base + "-kmod", base + "-bpf", base}
}

func DriverFromUnit(unit string) string {
	switch {
	case strings.HasSuffix(unit, "-modern-bpf"):
		return "modern_ebpf"
	case strings.HasSuffix(unit, "-kmod"):
		return "kmod"
	case strings.HasSuffix(unit, "-bpf"):
		return "ebpf"
	}
	return "unknown"
}

func Compat(kernel string, btf bool) (string, string) {
	var maj, min int
	parts := strings.SplitN(kernel, ".", 3)
	if len(parts) >= 2 {
		maj = atoi(parts[0])
		min = atoi(parts[1])
	}
	v := maj*100 + min
	switch {
	case v >= 508 && btf:
		return "full", "modern_ebpf supported"
	case v >= 404:
		return "partial", "legacy ebpf/kmod required"
	case v > 0:
		return "unsupported", "kernel too old"
	}
	return "unknown", "cannot parse kernel"
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func Probe(ctx context.Context, base, kernel string) Status {
	s := Status{Service: "not_installed", DriverStatus: "unknown", EventSource: "unknown"}
	_, err := os.Stat("/sys/kernel/btf/vmlinux")
	s.CompatLevel, s.CompatReason = Compat(kernel, err == nil)
	if out, err := run(ctx, "falco", "--version"); err == nil {
		s.Version = ParseVersion(out)
		s.Service = "stopped"
	} else {
		return s
	}
	for _, u := range ServiceUnits(base) {
		out, _ := run(ctx, "systemctl", "is-active", u)
		if strings.TrimSpace(out) == "active" {
			s.Service = "running"
			s.DriverType = DriverFromUnit(u)
			s.DriverStatus = "loaded"
			s.EventSource = "ok"
			break
		}
	}
	return s
}

func Restart(ctx context.Context, base string) error {
	for _, u := range ServiceUnits(base) {
		if out, _ := run(ctx, "systemctl", "is-enabled", u); strings.TrimSpace(out) == "enabled" {
			_, err := run(ctx, "systemctl", "restart", u)
			return err
		}
	}
	_, err := run(ctx, "systemctl", "restart", base)
	return err
}

var stockRuleFiles = []string{"/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml"}

func validateArgs(stock []string, files []string) []string {
	args := []string{}
	for _, f := range stock {
		if _, err := os.Stat(f); err == nil {
			args = append(args, "-V", f)
		}
	}
	for _, f := range files {
		args = append(args, "-V", f)
	}
	return args
}

func ValidateRules(ctx context.Context, files ...string) error {
	args := validateArgs(stockRuleFiles, files)
	out, err := run(ctx, "falco", args...)
	if err != nil {
		return &ValidationError{Output: out}
	}
	return nil
}

type ValidationError struct{ Output string }

func (e *ValidationError) Error() string { return "falco rule validation failed: " + e.Output }

type Output struct {
	UUID         string                 `json:"uuid"`
	Time         time.Time              `json:"time"`
	Rule         string                 `json:"rule"`
	Priority     string                 `json:"priority"`
	Output       string                 `json:"output"`
	Source       string                 `json:"source"`
	Hostname     string                 `json:"hostname"`
	Tags         []string               `json:"tags"`
	OutputFields map[string]interface{} `json:"output_fields"`
}

func Tail(ctx context.Context, path string, offset int64, fn func(line []byte, off int64)) error {
	for {
		f, err := os.Open(path)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
				continue
			}
		}
		if st, _ := f.Stat(); st != nil && st.Size() < offset {
			offset = 0
		}
		f.Seek(offset, io.SeekStart)
		r := bufio.NewReaderSize(f, 1<<20)
		for {
			line, err := r.ReadBytes('\n')
			if err == nil {
				offset += int64(len(line))
				fn(line, offset)
				continue
			}
			if len(line) > 0 {
				f.Seek(offset, io.SeekStart)
				r.Reset(f)
			}
			st, e1 := f.Stat()
			cur, e2 := os.Stat(path)
			if e1 == nil && e2 == nil && (!os.SameFile(st, cur) || cur.Size() < offset) {
				f.Close()
				offset = 0
				break
			}
			select {
			case <-ctx.Done():
				f.Close()
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
}

func Parse(line []byte) (*Output, error) {
	var o Output
	if err := json.Unmarshal(line, &o); err != nil {
		return nil, err
	}
	return &o, nil
}
