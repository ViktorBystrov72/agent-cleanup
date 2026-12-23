package audit

import "testing"

func TestParseAgeMounts(t *testing.T) {
	const root = "1 0 8:1 / / rw,relatime - ext4 /dev/root rw\n"
	const disabled = "2 1 8:1 /data /fixture rw,noatime - ext4 /dev/root rw\n"
	const bind = "3 1 8:1 /data /fixture/bb/thread-storage/a\\040b rw,relatime shared:1 - ext4 /dev/root rw\n"
	for _, tc := range []struct{ name, data string }{
		{"missing", ""},
		{"malformed", root + "invalid"},
		{"no parent", bind},
		{"noatime", root + disabled},
		{"ambiguous", root + root},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if parseAgeMounts("/fixture/bb", tc.data) != nil {
				t.Fatal("accepted unreliable mount data")
			}
		})
	}
	if mounts := parseAgeMounts("/fixture/bb", root+bind); !mounts["/fixture/bb/thread-storage/a b"] {
		t.Fatal(mounts)
	}
}
