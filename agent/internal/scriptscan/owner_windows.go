//go:build windows

package scriptscan

import "os"

func ownerUID(st os.FileInfo) int64 { return -1 }
