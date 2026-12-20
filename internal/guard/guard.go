// Package guard verifies local filesystem resources under the caller's collector lock.
package guard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

var (
	unsafePath = errors.New("unsafe or unverifiable resource path")
	changed    = errors.New("filesystem identity or contents changed")
	busy       = errors.New("resource in use")
	unknown    = errors.New("cannot establish process activity")
)

type key struct{ dev, ino uint64 }

func id(f os.FileInfo) key {
	s := f.Sys().(*syscall.Stat_t)
	return key{uint64(s.Dev), uint64(s.Ino)}
}
func (k key) String() string { return fmt.Sprintf("%d:%d", k.dev, k.ino) }

// Identity returns the decimal device:inode of a local directory or regular file.
// It does not establish ownership or authorize removal.
func Identity(path string) (string, error) {
	p, err := local(path)
	if err != nil {
		return "", err
	}
	f, err := os.Lstat(p)
	if err != nil || !ordinary(f) {
		return "", unsafePath
	}
	return id(f).String(), nil
}

func ordinary(f os.FileInfo) bool {
	return f.IsDir() || (f.Mode().IsRegular() && f.Sys().(*syscall.Stat_t).Nlink == 1)
}

func below(p, base string) bool {
	return p != base && strings.HasPrefix(p, strings.TrimSuffix(base, "/")+"/")
}

// Darwin exposes its system temporary directories through fixed aliases.
func canonical(p string) string {
	if runtime.GOOS == "darwin" {
		for _, base := range []string{"/var", "/tmp"} {
			if p == base || below(p, base) {
				return "/private" + p
			}
		}
	}
	return p
}

func local(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return "", unsafePath
	}
	p := canonical(path)
	for _, part := range strings.Split(p, "/") {
		if strings.EqualFold(part, ".bb") || strings.EqualFold(part, ".git") {
			return "", unsafePath
		}
	}
	// Reject links component by component, before looking inside them.
	base := "/"
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		base = filepath.Join(base, part)
		f, err := os.Lstat(base)
		if err != nil || f.Mode()&os.ModeSymlink != 0 {
			return "", unsafePath
		}
	}
	return p, nil
}

func overlap(p, q string) bool {
	p, q = strings.ToLower(p), strings.ToLower(q)
	return p == q || below(p, q) || below(q, p)
}

// Resolve even a missing protected leaf through its existing parent.
// A dangling link is not sufficient evidence of isolation.
func (s *snapshot) isolated(protected []string) error {
	p := s.path
	s.blocked = make(map[key]bool)
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return unsafePath
	}
	paths := []string{filepath.Join(home, ".bb")}
	for _, env := range []string{"BB_HOME", "BB_DATA_DIR"} {
		if dir := os.Getenv(env); dir != "" {
			paths = append(paths, dir)
		}
	}
	for _, q := range append(paths, protected...) {
		if !filepath.IsAbs(q) || filepath.Clean(q) != q || overlap(p, canonical(q)) {
			return unsafePath
		}
		base := q
		for {
			_, err := os.Lstat(base)
			if err == nil {
				break
			}
			if !errors.Is(err, os.ErrNotExist) || base == "/" {
				return unsafePath
			}
			base = filepath.Dir(base)
		}
		// Match objects as well as spellings (case, Unicode and mount aliases).
		f, err := os.Stat(base)
		if err != nil {
			return unsafePath
		}
		if base == q {
			s.blocked[id(f)] = true
		}
		for dir := base; dir != "/"; dir = filepath.Dir(dir) {
			ancestor, err := os.Stat(dir)
			if err != nil || id(ancestor).String() == s.identity {
				return unsafePath
			}
		}
		resolved, err := filepath.EvalSymlinks(base)
		if err != nil || overlap(p, filepath.Join(resolved, strings.TrimPrefix(q, base))) {
			return unsafePath
		}
	}
	return nil
}

// Check verifies a snapshot without deleting anything. Worktrees may contain a
// top-level .git file and require separate Git verification by the caller.
func Check(ctx context.Context, r model.Resource, roots, protected []string, reserved ...string) error {
	return collect(ctx, r, roots, protected, false, activity, reserved...)
}

// Remove repeats all checks and unlinks only verified disposable entries.
// The caller must enforce lifecycle policy, exclusive registration and locking.
// Git workspaces are never removed here.
func Remove(ctx context.Context, r model.Resource, roots, protected []string, reserved ...string) error {
	return collect(ctx, r, roots, protected, true, activity, reserved...)
}

type inspection func(context.Context, map[key]bool) error

func collect(ctx context.Context, r model.Resource, roots, protected []string, remove bool, inspect inspection, reserved ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	worktree := false
	switch r.Kind {
	case "worktree", "task-worktree":
		worktree = true
	case "scratch", "test", "review", "build", "log", "cache", "go-module":
	default:
		return errors.New("unsupported local resource")
	}
	if worktree && remove || r.Shared || r.LeaseUntil.After(time.Now()) || r.Identity == "" {
		return errors.New("resource is not eligible")
	}
	p, err := local(r.Path)
	if err != nil {
		return err
	}
	allowed := ""
	for _, root := range roots {
		base := canonical(root)
		if strings.EqualFold(p, base) || below(strings.ToLower(base), strings.ToLower(p)) {
			return unsafePath
		}
		if below(p, base) {
			if _, err := local(root); err != nil {
				return err
			}
			if allowed == "" || len(base) < len(allowed) {
				allowed = base
			}
		}
	}
	if allowed == "" {
		return unsafePath
	}
	s := snapshot{root: allowed, path: p, identity: r.Identity, worktree: worktree, entries: make(map[string]os.FileInfo), ids: make(map[key]bool)}
	s.reserved = make(map[string]bool, len(reserved))
	for _, k := range reserved {
		s.reserved[k] = true
	}
	if err := s.scan(ctx, protected, record); err != nil {
		return err
	}
	if err := inspect(ctx, s.ids); err != nil {
		return err
	}
	if err := s.scan(ctx, protected, verify); err != nil {
		return err
	}
	if remove {
		return s.scan(ctx, protected, unlink)
	}
	return ctx.Err()
}
