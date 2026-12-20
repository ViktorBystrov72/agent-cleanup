package guard

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"syscall"
)

func mountPoints() (map[string]bool, error) {
	const nowait = 2 // MNT_NOWAIT
	n, err := syscall.Getfsstat(nil, nowait)
	if err != nil || n < 1 {
		return nil, unsafePath
	}
	buf := make([]syscall.Statfs_t, n+1)
	n, err = syscall.Getfsstat(buf, nowait)
	if err != nil || n < 1 || n >= len(buf) {
		return nil, unsafePath
	}
	mounts := make(map[string]bool)
	for _, m := range buf[:n] {
		var path []byte
		for _, b := range m.Mntonname {
			if b == 0 {
				break
			}
			path = append(path, byte(b))
		}
		if len(path) == 0 || len(path) == len(m.Mntonname) {
			return nil, unsafePath
		}
		mounts[string(path)] = true
	}
	return mounts, nil
}

// Ask only for device and inode, including cwd and mapped files. No path
// traversal by lsof, and a failed scan cannot be mistaken for zero matches.
func activity(ctx context.Context, ids map[key]bool) error {
	cmd := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-FDi")
	var warnings bytes.Buffer
	cmd.Stderr = &warnings
	out, err := cmd.Output()
	if err != nil || warnings.Len() != 0 {
		return unknown
	}
	var dev uint64
	var haveDev, seen bool
	for line := range bytes.Lines(out) {
		switch line[0] {
		case 'p', 'f':
			haveDev = false
		case 'D':
			dev, err = strconv.ParseUint(string(bytes.TrimSpace(line[1:])), 0, 64)
			if err != nil {
				return unknown
			}
			haveDev = true
		case 'i':
			ino, err := strconv.ParseUint(string(bytes.TrimSpace(line[1:])), 10, 64)
			if err != nil || !haveDev {
				return unknown
			}
			seen = true
			if ids[key{dev, ino}] {
				return busy
			}
		}
	}
	if !seen {
		return unknown
	}
	return ctx.Err()
}
