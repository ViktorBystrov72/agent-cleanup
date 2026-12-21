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

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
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
	if r.Shared || r.Finished.Unix() <= 0 || r.Finished.After(now) || r.LeaseUntil.After(now) {
		return errors.New("cache shared or session still active")
	}
	if r.LastUsed.Unix() <= 0 {
		return errors.New("unknown cache use")
	}
	if !filepath.IsAbs(r.Path) || filepath.Clean(r.Path) != r.Path || r.Path == "/" || toolchain(r.Path) || toolchain(r.Purpose) {
		return errors.New("unsafe cache path or protected toolchain")
	}
	cutoff := retentionCutoff(r, now)
	if r.LastUsed.After(cutoff) {
		return errRecent
	}
	id, err := guard.Identity(r.Path)
	if err != nil || r.Identity != "" && id != r.Identity {
		return errCacheIdentity
	}
	parent, err := os.OpenRoot(filepath.Dir(r.Path))
	if err != nil {
		return errCacheTraversal
	}
	defer parent.Close()
	info, err := parent.Stat(".")
	if err != nil {
		return errCacheTraversal
	}
	dev := uint64(info.Sys().(*syscall.Stat_t).Dev)
	return checkCache(parent, filepath.Base(r.Path), id, dev, cutoff)
}

var (
	errRecent         = errors.New("cache used within retention period")
	errCacheIdentity  = errors.New("cache identity unverified")
	errCacheTraversal = errors.New("cache traversal failed")
	errCacheDevice    = errors.New("cache crosses a filesystem boundary")
)

// Check the device before opening each directory, including the cache root.
// Guard separately checks the mount table for same-device bind mounts.
func checkCache(parent *os.Root, name, id string, dev uint64, cutoff time.Time) error {
	if toolchain(name) || strings.EqualFold(name, ".bb") || strings.EqualFold(name, ".git") {
		return errors.New("protected cache entry")
	}
	info, err := parent.Lstat(name)
	if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
		return errors.New("unsafe or unreadable cache entry")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || id != "" && fmt.Sprintf("%d:%d", uint64(st.Dev), st.Ino) != id {
		return errCacheIdentity
	}
	if uint64(st.Dev) != dev {
		return errCacheDevice
	}
	if err := cacheTimes(info, cutoff); err != nil || !info.IsDir() {
		return err
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return errCacheTraversal
	}
	defer dir.Close()
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return errCacheIdentity
	}
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return errCacheTraversal
	}
	for _, entry := range entries {
		if err := checkCache(dir, entry.Name(), "", dev, cutoff); err != nil {
			return err
		}
	}
	return nil
}

func retentionCutoff(r model.Resource, now time.Time) time.Time {
	age := 72 * time.Hour
	if r.Kind == "cache" && (r.Purpose == "build-cache" || filepath.Base(r.Path) == "go-build" || filepath.Base(r.Path) == "build-cache") {
		age = 24 * time.Hour
	}
	return now.Add(-age)
}

// CacheValidator rechecks evidence of recent use in each guarded scan,
// including the last file stat immediately before unlink.
func CacheValidator(r model.Resource, now time.Time) func(os.FileInfo) error {
	if r.Kind != "cache" && r.Kind != "go-module" {
		return nil
	}
	cutoff := retentionCutoff(r, now)
	return func(info os.FileInfo) error {
		if toolchain(info.Name()) {
			return errors.New("protected toolchain in cache")
		}
		return cacheTimes(info, cutoff)
	}
}

func cacheTimes(info os.FileInfo, cutoff time.Time) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errCacheIdentity
	}
	if info.ModTime().Unix() <= 0 {
		return errors.New("unknown cache modification time")
	}
	if info.ModTime().After(cutoff) {
		return errRecent
	}
	// Directory reads during inventory can advance atime. Only regular
	// files provide additional evidence of access.
	if !info.IsDir() {
		if st.Nlink != 1 {
			return errors.New("shared cache file")
		}
		atime := accessTime(st)
		if atime.Unix() <= 0 {
			return errors.New("unknown cache access time")
		}
		if atime.After(cutoff) {
			return errRecent
		}
		return nil
	}
	return nil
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
