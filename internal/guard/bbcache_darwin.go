//go:build darwin

package guard

import (
	"os"
	"syscall"
	"time"
)

// mntNoatime disables access time updates on a mount (sys/mount.h).
const mntNoatime = 0x10000000

// bbTimes returns the access and modification times of a stat result.
func bbTimes(f os.FileInfo) (atime, mtime time.Time, ok bool) {
	s, ok := f.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, time.Time{}, false
	}
	return time.Unix(s.Atimespec.Sec, s.Atimespec.Nsec), time.Unix(s.Mtimespec.Sec, s.Mtimespec.Nsec), true
}

// bbNoatime reports whether the volume holding path keeps no access times,
// which makes an idle cache unverifiable.
func bbNoatime(path string) (bool, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false, err
	}
	return st.Flags&mntNoatime != 0, nil
}
