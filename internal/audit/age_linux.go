package audit

import (
	"os"
	"strings"
	"syscall"
	"time"
)

func accessTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Atim.Unix()) }

func ageMounts(home string) map[string]bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	return parseAgeMounts(home, string(data))
}

// Device numbers alone cannot distinguish bind mounts.
func parseAgeMounts(home, data string) map[string]bool {
	decode := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	mounts := make(map[string]bool)
	base := ""
	atime := false
	for line := range strings.SplitSeq(strings.TrimSuffix(data, "\n"), "\n") {
		f := strings.Split(line, " ")
		if len(f) < 10 || f[len(f)-4] != "-" || !strings.HasPrefix(f[4], "/") {
			return nil
		}
		path := decode.Replace(f[4])
		if within(home, path) && len(path) >= len(base) {
			if mounts[path] {
				return nil
			}
			base = path
			opts := "," + f[5] + ","
			atime = (strings.Contains(opts, ",rw,") || strings.Contains(opts, ",ro,")) && !strings.Contains(opts, ",noatime,")
		}
		mounts[path] = true
	}
	if !atime {
		return nil
	}
	return mounts
}
