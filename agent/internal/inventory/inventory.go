package inventory

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type Inventory struct {
	Hostname      string   `json:"hostname"`
	PrimaryIP     string   `json:"primary_ip"`
	AllIPs        []string `json:"all_ips"`
	OSName        string   `json:"os_name"`
	OSVersion     string   `json:"os_version"`
	KernelVersion string   `json:"kernel_version"`
	Arch          string   `json:"arch"`
	GlibcVersion  string   `json:"glibc_version"`
	CPUCores      int      `json:"cpu_cores"`
	MemoryMB      int64    `json:"memory_mb"`
	AgentVersion  string   `json:"agent_version"`
}

func Collect(version string) Inventory {
	inv := Inventory{Arch: runtime.GOARCH, CPUCores: runtime.NumCPU(), AgentVersion: version}
	inv.Hostname, _ = os.Hostname()
	inv.OSName, inv.OSVersion = osRelease("/etc/os-release")
	inv.KernelVersion = kernel()
	inv.MemoryMB = memMB()
	inv.GlibcVersion = glibc()
	inv.AllIPs, inv.PrimaryIP = ips()
	return inv
}

func ParseOSRelease(content string) (string, string) {
	kv := map[string]string{}
	for _, l := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	name := kv["ID"]
	if name == "" {
		name = kv["NAME"]
	}
	return name, kv["VERSION_ID"]
}

func osRelease(p string) (string, string) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "linux", ""
	}
	return ParseOSRelease(string(b))
}

func kernel() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err == nil {
		return strings.TrimSpace(string(b))
	}
	var u syscall.Utsname
	_ = syscall.Uname(&u)
	var sb strings.Builder
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}

func memMB() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fs := strings.Fields(s.Text())
		if len(fs) >= 2 && fs[0] == "MemTotal:" {
			kb, _ := strconv.ParseInt(fs[1], 10, 64)
			return kb / 1024
		}
	}
	return 0
}

func glibc() string {
	out, err := exec.Command("ldd", "--version").Output()
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(out), "\n")
	fs := strings.Fields(line)
	if len(fs) == 0 {
		return ""
	}
	return fs[len(fs)-1]
}

func ips() ([]string, string) {
	var all []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				all = append(all, n.IP.String())
			}
		}
	}
	primary := ""
	if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil {
		primary = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	} else if len(all) > 0 {
		primary = all[0]
	}
	return all, primary
}
