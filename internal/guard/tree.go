package guard

import (
	"context"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type phase int

const (
	record phase = iota
	verify
	unlink
)

type snapshot struct {
	root, path, identity string
	blocked              map[key]bool
	reserved             map[string]bool
	worktree             bool
	entries              map[string]os.FileInfo
	ids                  map[key]bool
	visited              int
	allocated            int64
	validate             func(os.FileInfo) error
	mutated              bool
	ready                func() error
}

// Each Root is used with a single component. Keep the parent open until
// removal and verify that the opened directory is the one we inspected.
func open(parent *os.Root, name string, want os.FileInfo) (*os.Root, error) {
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, unsafePath
	}
	f, err := dir.Stat(".")
	if err != nil || !os.SameFile(f, want) {
		dir.Close()
		return nil, changed
	}
	return dir, nil
}

func git(dir *os.Root, markerAllowed bool) bool {
	if !markerAllowed {
		if _, err := dir.Lstat(".git"); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	for _, name := range []string{"HEAD", "objects"} {
		if _, err := dir.Lstat(name); errors.Is(err, os.ErrNotExist) {
			return false
		} else if err != nil {
			return true
		}
	}
	return true
}

// Include same-device bind mounts, which device checks alone cannot see.
func (s *snapshot) checkMounts(mounts map[string]bool) error {
	for mount := range mounts {
		if below(mount, s.root) && overlap(mount, s.path) {
			return unsafePath
		}
	}
	return nil
}

func (s *snapshot) scan(ctx context.Context, protected []string, action phase) error {
	if err := s.isolated(protected); err != nil {
		return err
	}
	mounts, err := mountPoints()
	if err != nil {
		return errors.New("cannot verify mount table")
	}
	if err := s.checkMounts(mounts); err != nil {
		return err
	}
	s.visited = 0

	dir, err := os.OpenRoot("/")
	if err != nil {
		return unsafePath
	}
	defer func() { dir.Close() }()
	base := "/"
	for _, name := range strings.Split(filepath.Dir(s.path), "/") {
		if name == "" {
			continue
		}
		base = filepath.Join(base, name)
		f, err := dir.Lstat(name)
		if err != nil || !f.IsDir() || s.blocked[id(f)] || s.reserved[id(f).String()] {
			return unsafePath
		}
		if action == record {
			s.entries[base] = f
		} else if !os.SameFile(f, s.entries[base]) {
			return changed
		}
		next, err := open(dir, name, f)
		if err != nil {
			return err
		}
		dir.Close()
		dir = next
		if git(dir, false) {
			return errors.New("inside Git workspace")
		}
	}
	if err := s.walk(ctx, dir, s.path, action); err != nil {
		return err
	}
	if s.visited != len(s.ids) {
		return changed
	}
	return nil
}

func (s *snapshot) walk(ctx context.Context, parent *os.Root, path string, action phase) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name := filepath.Base(path)
	f, err := parent.Lstat(name)
	if err != nil || !ordinary(f) || f.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || strings.EqualFold(name, ".bb") {
		return unsafePath
	}
	if strings.EqualFold(name, ".git") && !(s.worktree && filepath.Dir(path) == s.path && f.Mode().IsRegular()) {
		return unsafePath
	}
	if s.validate != nil {
		if err := s.validate(f); err != nil {
			return err
		}
	}
	s.visited++
	k := id(f)
	if s.blocked[k] || s.reserved[k.String()] {
		return unsafePath
	}
	if path == s.path {
		if k.dev != id(s.entries[filepath.Dir(path)]).dev || k.String() != s.identity || s.worktree && !f.IsDir() {
			return changed
		}
	} else if k.dev != id(s.entries[s.path]).dev {
		return unsafePath
	}
	if action == record {
		if s.ids[k] {
			return unsafePath
		}
		blocks := f.Sys().(*syscall.Stat_t).Blocks
		if s.allocated < 0 || blocks < 0 || blocks > (math.MaxInt64-s.allocated)/512 {
			s.allocated = -1
		} else {
			s.allocated += blocks * 512
		}
		s.ids[k] = true
		s.entries[path] = f
	} else if old := s.entries[path]; old == nil || !os.SameFile(f, old) || old.Mode() != f.Mode() || !f.ModTime().Equal(old.ModTime()) || old.Size() != f.Size() {
		return changed
	}
	if f.IsDir() {
		dir, err := open(parent, name, f)
		if err != nil {
			return err
		}
		defer dir.Close()
		if git(dir, s.worktree && path == s.path) {
			return errors.New("Git metadata present")
		}
		children, err := fs.ReadDir(dir.FS(), ".")
		if err != nil {
			return unsafePath
		}
		for _, child := range children {
			if err := s.walk(ctx, dir, filepath.Join(path, child.Name()), action); err != nil {
				return err
			}
		}
	}
	if action == unlink {
		// Do not use RemoveAll: a newly arrived child must never be removed.
		if !s.mutated && s.ready != nil {
			if err := s.ready(); err != nil {
				return err
			}
		}
		if !s.attached(filepath.Dir(path)) {
			return changed
		}
		now, err := parent.Lstat(name)
		if err != nil || !ordinary(now) || !os.SameFile(f, now) {
			return changed
		}
		if !now.IsDir() && (now.Mode() != f.Mode() || now.Size() != f.Size() || !now.ModTime().Equal(f.ModTime())) {
			return changed
		}
		if s.validate != nil && !now.IsDir() {
			if err := s.validate(now); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := parent.Remove(name); err != nil {
			return errors.New("cannot remove verified entry")
		}
		s.mutated = true
	}
	return nil
}

// Check parents first so a replaced ancestor stops the lookup.
func (s *snapshot) attached(path string) bool {
	if path == "/" {
		return true
	}
	if !s.attached(filepath.Dir(path)) {
		return false
	}
	now, err := os.Lstat(path)
	return err == nil && os.SameFile(now, s.entries[path])
}
