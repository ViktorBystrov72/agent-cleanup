package audit

import (
	"syscall"
	"testing"
)

func TestVerifiedMounts(t *testing.T) {
	base := syscall.Statfs_t{}
	base.Mntonname[0] = '/'
	other := base
	other.Fsid.Val[0] = 1
	other.Mntonname[1] = 'm'
	disabled := base
	disabled.Flags = 0x10000000
	for _, tc := range []struct {
		name    string
		home    syscall.Statfs_t
		entries []syscall.Statfs_t
	}{
		{"missing", base, nil},
		{"unverified", base, []syscall.Statfs_t{other}},
		{"noatime", disabled, []syscall.Statfs_t{base}},
		{"conflicting flags", base, []syscall.Statfs_t{disabled}},
		{"missing path", base, []syscall.Statfs_t{base, {}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if verifiedMounts(tc.home, tc.entries) != nil {
				t.Fatal("accepted unreliable access times")
			}
		})
	}
	if mounts := verifiedMounts(base, []syscall.Statfs_t{base, other}); !mounts["/"] || !mounts["/m"] {
		t.Fatal(mounts)
	}
}
