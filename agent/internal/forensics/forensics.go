package forensics

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Item struct {
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Value  string `json:"value"`
	SHA256 string `json:"sha256,omitempty"`
}

const maxRead = 64 << 10

func readSmall(p string) (string, string) {
	f, err := os.Open(p)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxRead))
	h := sha256.Sum256(b)
	return string(b), hex.EncodeToString(h[:])
}

var deniedPrefixes = []string{"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/sudoers", "/root/.ssh", "/proc/", "/sys/", "/dev/", "/var/lib/hostguard", "/etc/hostguard", "/etc/ssl/private"}

const maxHashSize = 64 << 20

// CheckHashPath rejects relative, symlink-escaping and sensitive paths.
func CheckHashPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) {
		return "", fmt.Errorf("path must be absolute")
	}
	r, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	base := filepath.Base(r)
	if strings.HasPrefix(base, "id_") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") {
		return "", fmt.Errorf("path not allowed")
	}
	for _, d := range deniedPrefixes {
		if r == strings.TrimSuffix(d, "/") || strings.HasPrefix(r, strings.TrimSuffix(d, "/")+"/") || (!strings.HasSuffix(d, "/") && r == d) {
			return "", fmt.Errorf("path not allowed")
		}
	}
	st, err := os.Stat(r)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	if st.Size() > maxHashSize {
		return "", fmt.Errorf("file too large")
	}
	return r, nil
}

func HashFile(p string) (string, int64, error) {
	p, err := CheckHashPath(p)
	if err != nil {
		return "", 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashSize))
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func files(dirs ...string) []string {
	var out []string
	for _, d := range dirs {
		if m, _ := filepath.Glob(d); m != nil {
			out = append(out, m...)
		}
	}
	return out
}

// Baseline collects persistence-relevant artifacts: accounts, cron, systemd units, rc/profile,
// ssh authorized_keys, ld.so.preload, SUID binaries and listening sockets.
func Baseline() []Item {
	var items []Item
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(l, ":")
			if len(f) >= 7 {
				items = append(items, Item{Kind: "user", Key: f[0], Value: strings.Join([]string{f[0], f[2], f[3], f[5], f[6]}, ":")})
			}
		}
	}
	fix := func(kind string, paths []string) {
		for _, p := range paths {
			if st, err := os.Stat(p); err != nil || st.IsDir() {
				continue
			}
			v, h := readSmall(p)
			items = append(items, Item{Kind: kind, Key: p, Value: compact(v), SHA256: h})
		}
	}
	fix("cron", files("/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*"))
	fix("systemd", files("/etc/systemd/system/*.service", "/etc/systemd/system/*/*.service", "/usr/lib/systemd/system/*.service", "/lib/systemd/system/*.service"))
	fix("rc", files("/etc/rc.local", "/etc/rc.d/rc.local", "/etc/init.d/*"))
	fix("profile", files("/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/root/.bashrc", "/root/.bash_profile", "/home/*/.bashrc"))
	fix("ld_preload", files("/etc/ld.so.preload"))
	for _, p := range files("/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys") {
		b, _ := readSmall(p)
		for _, l := range strings.Split(b, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			h := sha256.Sum256([]byte(l))
			items = append(items, Item{Kind: "ssh_key", Key: p + "#" + hex.EncodeToString(h[:6]), Value: trunc(l, 200)})
		}
	}
	for _, root := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/tmp", "/var/tmp", "/dev/shm", "/home"} {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() && strings.Count(p, "/") > 5 {
				return fs.SkipDir
			}
			if info, e := d.Info(); e == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSetuid != 0 {
				h, _, _ := HashFile(p)
				items = append(items, Item{Kind: "suid", Key: p, Value: info.Mode().String(), SHA256: h})
			}
			return nil
		})
	}
	for _, l := range Listeners() {
		items = append(items, Item{Kind: "listen", Key: l.Proto + ":" + strconv.Itoa(l.Port), Value: l.Exe})
	}
	return items
}

func compact(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return trunc(strings.Join(out, "\n"), 4000)
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

type Listener struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	Inode string `json:"inode"`
	PID   int    `json:"pid"`
	Exe   string `json:"exe"`
}

func inodePIDs() map[string]int {
	m := map[string]int{}
	procs, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range procs {
		l, err := os.Readlink(fd)
		if err == nil && strings.HasPrefix(l, "socket:[") {
			pid, _ := strconv.Atoi(strings.Split(fd, "/")[2])
			m[strings.Trim(l[7:], "[]")] = pid
		}
	}
	return m
}

func Listeners() []Listener {
	pids := inodePIDs()
	var out []Listener
	seen := map[string]bool{}
	for _, src := range []struct{ f, proto, state string }{{"/proc/net/tcp", "tcp", "0A"}, {"/proc/net/tcp6", "tcp", "0A"}, {"/proc/net/udp", "udp", "07"}, {"/proc/net/udp6", "udp", "07"}} {
		f, err := os.Open(src.f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 10 || fs[3] != src.state {
				continue
			}
			_, hp, _ := strings.Cut(fs[1], ":")
			port, _ := strconv.ParseInt(hp, 16, 32)
			k := src.proto + strconv.Itoa(int(port))
			if seen[k] {
				continue
			}
			seen[k] = true
			l := Listener{Proto: src.proto, Port: int(port), Inode: fs[9], PID: pids[fs[9]]}
			if l.PID > 0 {
				l.Exe, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", l.PID))
			}
			out = append(out, l)
		}
		f.Close()
	}
	return out
}

type Proc struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	UID     string `json:"uid"`
	Exe     string `json:"exe"`
	Cmdline string `json:"cmdline"`
	Cwd     string `json:"cwd,omitempty"`
	Start   string `json:"start_ticks,omitempty"`
	Deleted bool   `json:"exe_deleted"`
}

func ReadProc(pid int) (Proc, bool) {
	d := fmt.Sprintf("/proc/%d", pid)
	st, err := os.ReadFile(d + "/stat")
	if err != nil {
		return Proc{}, false
	}
	p := Proc{PID: pid}
	if i := strings.LastIndexByte(string(st), ')'); i > 0 {
		f := strings.Fields(string(st)[i+1:])
		if len(f) > 19 {
			p.PPID, _ = strconv.Atoi(f[1])
			p.Start = f[19]
		}
	}
	p.Exe, _ = os.Readlink(d + "/exe")
	p.Deleted = strings.HasSuffix(p.Exe, " (deleted)")
	p.Cwd, _ = os.Readlink(d + "/cwd")
	if b, err := os.ReadFile(d + "/cmdline"); err == nil {
		p.Cmdline = trunc(strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " ")), 1000)
	}
	if b, err := os.ReadFile(d + "/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Uid:") {
				if f := strings.Fields(l); len(f) > 1 {
					p.UID = f[1]
				}
			}
		}
	}
	return p, true
}

func Processes() []Proc {
	var out []Proc
	ds, _ := os.ReadDir("/proc")
	for _, d := range ds {
		if pid, err := strconv.Atoi(d.Name()); err == nil {
			if p, ok := ReadProc(pid); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func tail(p string, n int) []string {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	if len(b) > 1<<20 {
		b = b[len(b)-1<<20:]
	}
	ls := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return ls
}

func cmdOut(name string, args ...string) string {
	c := exec.Command(name, args...)
	b, _ := c.Output()
	return trunc(string(b), 64<<10)
}

// Collect gathers a one-shot triage package. Params: pid (focus process tree), paths (files to hash).
func Collect(params json.RawMessage) map[string]any {
	var p struct {
		PID   int      `json:"pid"`
		Paths []string `json:"paths"`
	}
	_ = json.Unmarshal(params, &p)
	procs := Processes()
	out := map[string]any{"collected_at": time.Now().UTC(), "hostname": hostname(), "processes": procs, "listeners": Listeners(),
		"connections": cmdOut("ss", "-antup"), "logins": cmdOut("last", "-n", "30", "-w"), "who": cmdOut("who"),
		"auth_log": append(tail("/var/log/auth.log", 200), tail("/var/log/secure", 200)...)}
	var susp []Proc
	for _, pr := range procs {
		if pr.Deleted || strings.HasPrefix(pr.Exe, "/tmp/") || strings.HasPrefix(pr.Exe, "/dev/shm/") || strings.HasPrefix(pr.Exe, "/var/tmp/") {
			susp = append(susp, pr)
		}
	}
	out["suspicious_processes"] = susp
	if p.PID > 0 {
		out["focus"] = tree(procs, p.PID)
		if pr, ok := ReadProc(p.PID); ok && pr.Exe != "" {
			p.Paths = append(p.Paths, strings.TrimSuffix(pr.Exe, " (deleted)"))
			if env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", p.PID)); err == nil {
				out["focus_environ"] = redact(strings.Split(string(env), "\x00"))
			}
		}
	}
	hashes := []map[string]any{}
	for _, f := range p.Paths {
		h, n, err := HashFile(f)
		m := map[string]any{"path": f, "sha256": h, "size": n}
		if err != nil {
			m["error"] = err.Error()
		}
		hashes = append(hashes, m)
	}
	out["file_hashes"] = hashes
	return out
}

func tree(all []Proc, pid int) map[string]any {
	by := map[int]Proc{}
	for _, p := range all {
		by[p.PID] = p
	}
	var anc []Proc
	for cur, i := by[pid].PPID, 0; cur > 1 && i < 20; i++ {
		p, ok := by[cur]
		if !ok {
			break
		}
		anc = append(anc, p)
		cur = p.PPID
	}
	var kids []Proc
	for _, p := range all {
		if p.PPID == pid {
			kids = append(kids, p)
		}
	}
	return map[string]any{"process": by[pid], "ancestors": anc, "children": kids}
}

func redact(env []string) []string {
	var out []string
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		u := strings.ToUpper(k)
		if k == "" {
			continue
		}
		if strings.Contains(u, "PASS") || strings.Contains(u, "SECRET") || strings.Contains(u, "TOKEN") || strings.Contains(u, "KEY") {
			e = k + "=***"
		}
		out = append(out, e)
	}
	return out
}

func hostname() string { h, _ := os.Hostname(); return h }
