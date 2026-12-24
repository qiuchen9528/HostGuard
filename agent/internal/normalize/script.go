package normalize

import (
	"strings"

	"github.com/hostguard/hostguard/agent/internal/scriptscan"
)

var interpreters = map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "python": true, "python2": true, "python3": true, "perl": true, "php": true, "ruby": true, "node": true}

func ScriptPath(cmdline string) string {
	f := strings.Fields(cmdline)
	if len(f) < 2 {
		return ""
	}
	base := f[0]
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimRight(base, "0123456789.")
	if !interpreters[base] && !interpreters[f[0]] {
		return ""
	}
	for _, a := range f[1:] {
		if a == "-c" || a == "-e" {
			return ""
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.HasPrefix(a, "/") {
			return a
		}
		return ""
	}
	return ""
}

func AttachScript(m map[string]any) {
	p, _ := m["process"].(map[string]any)
	if p == nil {
		return
	}
	cl, _ := p["cmdline"].(*string)
	if cl == nil {
		return
	}
	path := ScriptPath(*cl)
	if path == "" {
		return
	}
	r, err := scriptscan.Scan(path)
	if err != nil {
		return
	}
	m["script"] = r
}
