package resources

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

func toolchain(path string) bool {
	for _, part := range strings.Split(strings.ToLower(path), "/") {
		if part == "toolchain" || part == "toolchains" || strings.HasPrefix(part, "toolchain@") || part == "goroot" || part == "sdk" {
			return true
		}
	}
	return false
}

// CacheEligible checks a registered cache without removing it. Pressure never
// overrides proof of use, ownership, or the minimum retention interval.
func CacheEligible(r model.Resource, now time.Time, pressure bool) error {
	if r.Kind != "cache" && r.Kind != "go-module" {
		return errors.New("unsupported cache kind")
	}
	if r.Shared || r.Finished.IsZero() || r.Finished.After(now) || r.LeaseUntil.After(now) {
		return errors.New("cache shared or session still active")
	}
	if r.LastUsed.Unix() <= 0 {
		return errors.New("unknown cache use")
	}
	if !filepath.IsAbs(r.Path) || filepath.Clean(r.Path) != r.Path || r.Path == "/" || toolchain(r.Path) || toolchain(r.Purpose) {
		return errors.New("unsafe cache path or protected toolchain")
	}
	age := 72 * time.Hour
	if r.Kind == "cache" && (r.Purpose == "build-cache" || filepath.Base(r.Path) == "go-build" || filepath.Base(r.Path) == "build-cache") {
		age = 24 * time.Hour
	}
	cutoff := now.Add(-age)
	recent := errors.New("cache used within retention period")
	if r.LastUsed.After(cutoff) {
		return recent
	}
	return filepath.WalkDir(r.Path, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("cache traversal failed")
		}
		if toolchain(d.Name()) {
			return errors.New("protected toolchain in cache")
		}
		info, err := d.Info()
		if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
			return errors.New("unsafe or unreadable cache entry")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (path == r.Path && r.Identity != "" && fmt.Sprintf("%d:%d", st.Dev, st.Ino) != r.Identity) {
			return errors.New("cache identity unverified")
		}
		if info.ModTime().After(cutoff) {
			return recent
		}
		// Reading a directory during a scan can itself advance its atime.
		if !info.IsDir() {
			if st.Nlink != 1 {
				return errors.New("shared cache file")
			}
			if accessTime(st).After(cutoff) {
				return recent
			}
		}
		return nil
	})
}

const gib = 1 << 30

var limits = []struct {
	name, path string
	size       int64
}{
	{"Go modules", "go/pkg/mod", 5 * gib},
	{"Go build", ".cache/go-build", 3 * gib},
	{"Go build", "Library/Caches/go-build", 3 * gib},
	{"npm", ".npm/_cacache", 1 * gib},
	{"pip", ".cache/pip", 2 * gib},
	{"pip", "Library/Caches/pip", 2 * gib},
	{"pnpm", "Library/pnpm/store", 5 * gib},
	{"pnpm", ".local/share/pnpm/store", 5 * gib},
	{"Homebrew", "Library/Caches/Homebrew", gib},
	{"uv", ".cache/uv", 2 * gib},
	{"Maven", ".m2/repository", 3 * gib},
	{"Cargo", ".cargo/registry", 5 * gib},
	{"Gradle", ".gradle/caches", 3 * gib},
}

// Warnings reports common caches over their soft limits. It never reads file
// contents, follows symbolic links, or authorizes deletion.
func Warnings(ctx context.Context, home string) []string {
	var result []string
	if !filepath.IsAbs(home) || ctx.Err() != nil {
		return nil
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return []string{"Cache home unavailable"}
	}
	defer root.Close()
	for _, limit := range limits {
		if ctx.Err() != nil {
			break
		}
		path := ""
		for _, part := range strings.Split(limit.path, "/") {
			path = filepath.Join(path, part)
			info, e := root.Lstat(path)
			if e != nil || !info.IsDir() {
				path = ""
				break
			}
		}
		if path == "" {
			continue
		}
		var total int64
		err = fs.WalkDir(root.FS(), path, func(_ string, d fs.DirEntry, e error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e != nil {
				return e
			}
			if d.Type().IsRegular() {
				info, e := d.Info()
				if e != nil {
					return e
				}
				total += info.Size()
				if total > limit.size {
					return fs.SkipAll
				}
			}
			return nil
		})
		if ctx.Err() != nil {
			break
		}
		if total > limit.size {
			result = append(result, fmt.Sprintf("%s cache (%s) exceeds %d GiB", limit.name, path, limit.size/gib))
		} else if err != nil {
			result = append(result, limit.name+" cache scan incomplete")
		}
	}
	return result
}
