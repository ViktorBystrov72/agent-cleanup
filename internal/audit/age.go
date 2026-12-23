package audit

import (
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// WalkDir visits shards before the README and trim markers. Keep only a
// subtotal per candidate until the entire layout has been observed.
type buildCache struct {
	id           string
	shards       int
	readme, trim bool
	bytes        int64
}

var numberedGoCache = regexp.MustCompile(`^go[0-9]+-cache$`)

type ageScan struct {
	cutoff     time.Time
	mounts     map[string]bool // nil when the mount list or access times cannot be trusted
	incomplete bool
	skipped    string
	device     uint64
	caches     map[string]*buildCache
}

func newAgeScan(home string) ageScan {
	return ageScan{cutoff: time.Now().Add(-24 * time.Hour), mounts: ageMounts(home), caches: make(map[string]*buildCache)}
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func cacheKey(name string) bool {
	return len(name) == 66 && name[64] == '-' && (name[65] == 'a' || name[65] == 'd') && lowerHex(name[:64])
}

func oldEnough(atime, mtime, cutoff time.Time) bool {
	return atime.Unix() > 0 && mtime.Unix() > 0 && !atime.After(cutoff) && !mtime.After(cutoff)
}

func excludedCacheDir(rel, name string) bool {
	switch strings.ToLower(name) {
	case ".git", "attachments", "gomodcache", "go-mod", "go-mod-cache", "gomod", "modcache", "go-modcache", "go-module-cache":
		return true
	case "mod":
		return strings.HasSuffix(strings.ToLower(rel), "/pkg/mod")
	}
	return false
}

// A skipped directory covers a contiguous run in the existing depth-first
// walk. Do not prune the walk itself: the disk totals still need these files.
func (a *ageScan) observe(path, rel, id string, info fs.FileInfo, st *syscall.Stat_t) {
	if a.mounts == nil || a.incomplete {
		return
	}
	if a.skipped != "" {
		if within(path, a.skipped) {
			return
		}
		a.skipped = ""
	}
	name := info.Name()
	if !info.IsDir() {
		if !info.Mode().IsRegular() || st.Nlink != 1 {
			return
		}
		if name != "README" && name != "trim.txt" && !cacheKey(name) {
			return
		}
	}
	if a.mounts[path] || uint64(st.Dev) != a.device || (info.IsDir() && excludedCacheDir(rel, name)) {
		if info.IsDir() {
			a.skipped = path
		}
		return
	}
	parent, _ := filepath.Split(path)
	parent = strings.TrimSuffix(parent, "/")
	if info.IsDir() {
		location := strings.TrimPrefix(rel, id+"/")
		switch {
		case location == "go-build", location == "go-cache", location == "gocache", numberedGoCache.MatchString(location),
			location == "go-local/build-cache", location == ".cache/go-build":
			a.caches[path] = &buildCache{id: id}
		default:
			if len(name) == 2 && lowerHex(name) {
				if c := a.caches[parent]; c != nil {
					c.shards++
				}
			}
		}
		return
	}
	if name == "README" || name == "trim.txt" {
		if c := a.caches[parent]; c != nil {
			if name == "README" {
				c.readme = true
			} else {
				c.trim = true
			}
		}
		return
	}
	root, shard := filepath.Split(parent)
	if shard != name[:2] {
		return
	}
	if c := a.caches[strings.TrimSuffix(root, "/")]; c != nil && oldEnough(accessTime(st), info.ModTime(), a.cutoff) {
		c.bytes += st.Blocks * 512
	}
}

const ageHeading = "## BB Go build cache estimates (24h or older)"

func (d diskScan) writeAge(w io.Writer, threads map[string]thread, complete bool) {
	fmt.Fprintf(w, "\n%s\n\nReview only. Filesystem access and modification timestamps are estimates, never proof of disuse.\n\n", ageHeading)
	if !complete || d.partialBB || d.partialRoots || d.age.incomplete || d.age.mounts == nil {
		fmt.Fprintln(w, "Estimate: unknown.")
		return
	}
	sizes := make(map[string]int64)
	for _, c := range d.age.caches {
		if t, ok := threads[c.id]; ok && t.DeletedAt == nil && c.readme && c.trim && c.shards == 256 && c.bytes > 0 {
			sizes[c.id] += c.bytes
		}
	}
	if len(sizes) == 0 {
		fmt.Fprintln(w, "Estimate: unknown. No qualifying files observed.")
		return
	}
	fmt.Fprint(w, "| ID | Estimated allocated bytes | Size |\n|---|---:|---:|\n")
	for _, id := range ranked(sizes) {
		fmt.Fprintf(w, "| %s | %d | %s |\n", id, sizes[id], displaySize(sizes[id]))
	}
}
