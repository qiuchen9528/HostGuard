//go:build !windows

package scriptscan

import (
	"os"
	"syscall"
)

func ownerUID(st os.FileInfo) int64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int64(s.Uid)
	}
	return -1
}
