package scriptscan

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const MaxScriptBytes = 256 * 1024

type Hit struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Weight   int    `json:"weight"`
	Line     int    `json:"line"`
	Snippet  string `json:"snippet"`
}

type Result struct {
	Path       string   `json:"path"`
	SHA256     string   `json:"sha256"`
	Size       int64    `json:"size"`
	OwnerUID   int64    `json:"owner_uid"`
	Mode       string   `json:"mode"`
	Truncated  bool     `json:"truncated"`
	Hits       []Hit    `json:"hits"`
	Categories []string `json:"categories"`
	Score      int      `json:"score"`
}

type sig struct {
	id, category string
	weight       int
	re           *regexp.Regexp
}

func s(id, cat string, w int, pat string) sig {
	return sig{id, cat, w, regexp.MustCompile(pat)}
}

var sigs = []sig{
	s("revshell.dev_tcp", "reverse_shell", 10, `/dev/(tcp|udp)/[^\s/]+/\d+`),
	s("revshell.bash_i", "reverse_shell", 10, `bash\s+-i\s*>&`),
	s("revshell.nc_e", "reverse_shell", 10, `\b(nc|ncat|netcat)\b[^\n|;]*\s-(e|c)\s`),
	s("revshell.socat_exec", "reverse_shell", 10, `socat\b[^\n]*\bexec:`),
	s("revshell.py_socket_dup", "reverse_shell", 10, `(?s)socket[^\n]*connect[^\n]*\n?.*dup2\(`),
	s("revshell.py_pty", "reverse_shell", 8, `pty\.spawn\(\s*["']/bin/(ba)?sh`),
	s("revshell.perl_sock", "reverse_shell", 10, `socket\(S,\s*PF_INET`),
	s("dlexec.pipe_shell", "download_exec", 8, `(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|da|z)?sh\b`),
	s("dlexec.pipe_interp", "download_exec", 8, `(curl|wget)\b[^\n]*\|\s*(python[0-9.]*|perl|ruby|php)\b`),
	s("dlexec.sub_shell", "download_exec", 8, `(ba)?sh\s+-c\s+["']?\$\((curl|wget)\b`),
	s("dlexec.fetch_run", "download_exec", 5, `(curl|wget)\b[^\n]*(-o|-O|>)\s*/(tmp|var/tmp|dev/shm)/[^\s;&|]+[^\n]*(;|&&)\s*(chmod\s+\+x|sh|bash)`),
	s("obf.b64_exec", "obfuscation", 7, `base64\s+(-d|--decode)[^\n]*\|\s*(ba|da|z)?sh\b`),
	s("obf.eval_b64", "obfuscation", 7, `eval\s*[\("'\x60$]*[^\n]*(base64|b64decode|decode_base64|base64_decode)`),
	s("obf.py_exec_b64", "obfuscation", 7, `exec\(\s*(__import__\(.base64.\)|base64)\.b64decode`),
	s("obf.long_b64", "obfuscation", 3, `[A-Za-z0-9+/]{400,}={0,2}`),
	s("persist.cron", "persistence", 5, `(crontab\s+-|/etc/cron\.[a-z]+/|/var/spool/cron/)`),
	s("persist.rc_local", "persistence", 5, `>>?\s*/etc/(rc\.local|profile(\.d/[^\s]+)?|bash\.bashrc)`),
	s("persist.authkeys", "persistence", 6, `>>?\s*[^\s]*\.ssh/authorized_keys`),
	s("persist.ld_preload", "persistence", 8, `/etc/ld\.so\.preload`),
	s("persist.systemd", "persistence", 4, `>>?\s*/etc/systemd/system/[^\s]+\.service`),
	s("privesc.suid", "privesc", 7, `chmod\s+([0-7]?[2-7][0-7]{3}|[ugo]*\+s)\s`),
	s("privesc.sudoers", "privesc", 8, `>>?\s*/etc/sudoers(\.d/[^\s]+)?|NOPASSWD:\s*ALL`),
	s("privesc.passwd", "privesc", 8, `>>?\s*/etc/(passwd|shadow)\b|useradd\b[^\n]*-(o|u\s*0)\b`),
	s("evasion.clear_logs", "defense_evasion", 6, `(>\s*|truncate\s+-s\s*0\s+|rm\s+(-[a-z]+\s+)*)/var/log/(auth\.log|secure|wtmp|btmp|lastlog|syslog|messages)`),
	s("evasion.history", "defense_evasion", 3, `(unset\s+HISTFILE|HISTFILESIZE=0|history\s+-c)`),
	s("evasion.stop_sec", "defense_evasion", 8, `(systemctl|service)\s+(stop|disable)\s+(falco|hostguard-agent|auditd|ufw|firewalld|aliyun|cloudmonitor)|setenforce\s+0`),
	s("destroy.rm_root", "destructive", 9, `rm\s+(-[a-zA-Z]+\s+)+(/|/\*|/etc|/boot|/usr|/var)(\s|$)`),
	s("destroy.dd_disk", "destructive", 9, `dd\s+[^\n]*of=/dev/(sd[a-z]|nvme\d|vd[a-z]|xvd[a-z])\b|mkfs(\.[a-z0-9]+)?\s+/dev/`),
	s("miner.names", "cryptominer", 9, `\b(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing)\b|stratum\+tcp://|pool\.(minexmr|supportxmr|nanopool)`),
	s("cred.dump", "credential_access", 6, `(cat|cp|scp|base64)\s+[^\n]*(/etc/shadow|\.ssh/id_[a-z0-9]+|/\.aws/credentials)`),
}

func Scan(path string) (*Result, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || strings.HasPrefix(clean, "/proc/") || strings.HasPrefix(clean, "/sys/") || strings.HasPrefix(clean, "/dev/") && !strings.HasPrefix(clean, "/dev/shm/") {
		return nil, os.ErrInvalid
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	r := &Result{Path: real, Size: st.Size(), Mode: st.Mode().Perm().String(), OwnerUID: ownerUID(st)}
	h := sha256.New()
	buf, err := io.ReadAll(io.TeeReader(io.LimitReader(f, MaxScriptBytes+1), h))
	if err != nil {
		return nil, err
	}
	if len(buf) > MaxScriptBytes {
		buf = buf[:MaxScriptBytes]
		r.Truncated = true
		r.SHA256 = ""
		full := sha256.New()
		if _, err := f.Seek(0, 0); err == nil {
			if _, err := io.Copy(full, f); err == nil {
				r.SHA256 = hex.EncodeToString(full.Sum(nil))
			}
		}
	} else {
		r.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	r.Hits, r.Categories, r.Score = Analyze(string(buf))
	return r, nil
}

func Analyze(text string) ([]Hit, []string, int) {
	lines := strings.Split(text, "\n")
	offsets := make([]int, len(lines))
	pos := 0
	for i, l := range lines {
		offsets[i] = pos
		pos += len(l) + 1
	}
	lineOf := func(off int) int {
		return sort.Search(len(offsets), func(i int) bool { return offsets[i] > off }) - 1
	}
	var hits []Hit
	cats := map[string]int{}
	for _, sg := range sigs {
		loc := sg.re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		li := lineOf(loc[0])
		if li < 0 {
			li = 0
		}
		if isComment(lines[li]) {
			continue
		}
		sn := strings.TrimSpace(lines[li])
		if len(sn) > 160 {
			sn = sn[:160] + "..."
		}
		hits = append(hits, Hit{ID: sg.id, Category: sg.category, Weight: sg.weight, Line: li + 1, Snippet: sn})
		if sg.weight > cats[sg.category] {
			cats[sg.category] = sg.weight
		}
	}
	var cl []string
	score := 0
	for c, w := range cats {
		cl = append(cl, c)
		score += w
	}
	sort.Strings(cl)
	return hits, cl, score
}

func isComment(l string) bool {
	t := strings.TrimSpace(l)
	return strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "#!")
}
