package audit

import (
	"syscall"
	"time"
)

func accessTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Atimespec.Unix()) }

func ageMounts(home string) map[string]bool {
	const nowait = 2 // MNT_NOWAIT
	var base syscall.Statfs_t
	if syscall.Statfs(home, &base) != nil {
		return nil
	}
	n, err := syscall.Getfsstat(nil, nowait)
	if err != nil || n < 1 {
		return nil
	}
	buf := make([]syscall.Statfs_t, n+1)
	n, err = syscall.Getfsstat(buf, nowait)
	if err != nil || n < 1 || n >= len(buf) {
		return nil
	}
	return verifiedMounts(base, buf[:n])
}

func verifiedMounts(base syscall.Statfs_t, entries []syscall.Statfs_t) map[string]bool {
	const noAtime = 0x10000000 // MNT_NOATIME
	if base.Flags&noAtime != 0 {
		return nil
	}
	mounts := make(map[string]bool, len(entries))
	verified := false
	for _, m := range entries {
		var path []byte
		for _, b := range m.Mntonname {
			if b == 0 {
				break
			}
			path = append(path, byte(b))
		}
		if len(path) == 0 || path[0] != '/' || len(path) == len(m.Mntonname) {
			return nil
		}
		mounts[string(path)] = true
		if m.Fsid == base.Fsid && m.Flags&noAtime == 0 {
			verified = true
		}
	}
	if !verified {
		return nil
	}
	return mounts
}
