// Package inventory observes local resources without acquiring ownership.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

// Root describes one independently reconciled filesystem inventory.
type Root struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	TaskPattern string `json:"task_pattern,omitempty"`
}

// Validate checks configuration without accessing the filesystem.
func (r Root) Validate() error {
	if !safePath(r.Path, false) {
		return unsafePath
	}
	switch r.Kind {
	case "worktree", "test", "review", "build", "cache", "go-module", "shared-cache":
	default:
		return errors.New("unsupported inventory kind")
	}
	if r.TaskPattern != "" {
		re, err := regexp.Compile(r.TaskPattern)
		if err != nil || re.NumSubexp() != 1 {
			return errors.New("task pattern must have one capture group")
		}
	}
	return nil
}

type scanner struct {
	root      Root
	protected protection
	baseInfo  os.FileInfo
	pattern   *regexp.Regexp
	rows      []model.Observation
	complete  bool
	names     map[string]bool
}

func start(ctx context.Context, r Root, protected []string) (*scanner, *os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, nil, err
	}
	bounds, err := prepareProtection(protected)
	if err != nil || bounds.blocked(r.Path, r.Kind == "shared-cache") {
		return nil, nil, unsafePath
	}
	dir, err := bounds.directory(r.Path, r.Kind == "shared-cache")
	if err != nil {
		return nil, nil, unsafePath
	}
	info, err := dir.Stat(".")
	if err != nil {
		dir.Close()
		return nil, nil, unsafePath
	}
	s := &scanner{root: r, protected: bounds, baseInfo: info, complete: true, pattern: ticket}
	if r.TaskPattern != "" {
		s.pattern = regexp.MustCompile(r.TaskPattern)
	}
	return s, dir, nil
}

// Result tracks the directory listing separately from the validity of
// each checkout. A broken Git pointer does not hide a vanished sibling.
type Result struct {
	Rows           []model.Observation
	Complete       bool
	root, identity string
	names          map[string]bool
}

// Current checks that the scan still refers to the same inventory root.
func (r Result) Current() bool {
	id, err := guard.Identity(r.root)
	return err == nil && id == r.identity
}

// Missing requires a complete listing and a second check of the exact
// direct child. Unreadable directories and dangling links prove no absence.
func (r Result) Missing(path string) bool {
	if r.names == nil || filepath.Dir(path) != r.root || r.names[filepath.Base(path)] {
		return false
	}
	dir, err := directory(r.root)
	if err != nil {
		return false
	}
	defer dir.Close()
	_, err = dir.Lstat(filepath.Base(path))
	return errors.Is(err, os.ErrNotExist) && r.Current()
}

// Scan returns usable observations even when a sibling cannot be inspected.
func Scan(ctx context.Context, r Root, protected []string) ([]model.Observation, bool, error) {
	result, err := ScanRoot(ctx, r, protected)
	return result.Rows, result.Complete, err
}

// ScanRoot retains worktree membership evidence for partial reconciliation.
func ScanRoot(ctx context.Context, r Root, protected []string) (Result, error) {
	s, dir, err := start(ctx, r, protected)
	if err != nil {
		return Result{}, err
	}
	defer dir.Close()
	if r.Kind == "shared-cache" {
		s.measure(ctx, r.Path, s.baseInfo)
	} else {
		s.visit(ctx, dir, r.Path)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	root, err := s.observation(r.Path, s.baseInfo)
	if err != nil {
		return Result{}, unsafePath
	}
	return Result{Rows: s.rows, Complete: s.complete, root: r.Path, identity: root.Identity, names: s.names}, nil
}

var (
	modulePart    = regexp.MustCompile(`^([a-z0-9._~-]|![a-z])+$`)
	moduleVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([a-z0-9-]|![a-z])+(\.([a-z0-9-]|![a-z])+)*)?(\+incompatible)?$`)
)

// The download index is separate from unpacked versions. Never search
// inside a version, even if its source tree contains version-like names.
func (s *scanner) moduleEntry(base, name string) (descend, version bool) {
	part, v, ok := strings.Cut(name, "@")
	if !modulePart.MatchString(part) || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") {
		return false, false
	}
	if base == s.root.Path {
		switch part {
		case "cache", "download", "sumdb", "vcs", "toolchain", "toolchains", "goroot", "sdk":
			return false, false
		}
	}
	// Only the exact Go toolchain module is reserved under golang.org.
	if ok && part == "toolchain" && base == filepath.Join(s.root.Path, "golang.org") {
		return false, false
	}
	return !ok, ok && moduleVersion.MatchString(v)
}

func (s *scanner) visit(ctx context.Context, dir *os.Root, base string) {
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		s.complete = false
	} else if s.root.Kind == "worktree" {
		s.names = make(map[string]bool, len(entries))
		for _, entry := range entries {
			s.names[entry.Name()] = true
		}
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		path := filepath.Join(base, name)
		if !safePath(path, false) {
			s.complete = false
			continue
		}
		descend := false
		if s.root.Kind == "go-module" {
			var version bool
			descend, version = s.moduleEntry(base, name)
			if !descend && !version {
				continue
			}
		}
		if s.protected.blocked(path, !descend) {
			s.complete = false
			continue
		}
		info, err := dir.Lstat(name)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || device(info) != device(s.baseInfo) {
			s.complete = false
			continue
		}
		if s.protected.roots[identity(info)] || !descend && s.protected.ancestors[identity(info)] {
			s.complete = false
			continue
		}
		if !info.IsDir() {
			if info.Mode().IsRegular() {
				switch s.root.Kind {
				case "test", "review", "build", "cache":
					s.measure(ctx, path, info)
				}
			}
			continue
		}
		switch {
		case descend:
			sub, err := child(dir, name, info)
			if err != nil {
				s.complete = false
				continue
			}
			s.visit(ctx, sub, path)
			sub.Close()
		case s.root.Kind == "worktree":
			o, err := s.inspect(ctx, path, info)
			if err == nil {
				s.rows = append(s.rows, o)
			} else if !errors.Is(err, notLinked) {
				s.complete = false
			}
		default:
			s.measure(ctx, path, info)
		}
	}
}

func (s *scanner) observation(path string, info os.FileInfo) (model.Observation, error) {
	id, err := guard.Identity(path)
	if err != nil || id != fmt.Sprintf("%d:%d", device(info), info.Sys().(*syscall.Stat_t).Ino) {
		return model.Observation{}, unsafePath
	}
	return model.Observation{Kind: s.root.Kind, Root: s.root.Path, Path: path, Identity: id, Allocated: -1}, nil
}

func (s *scanner) measure(ctx context.Context, path string, info os.FileInfo) {
	o, err := s.observation(path, info)
	if err != nil {
		s.complete = false
		return
	}
	if s.root.Kind != "shared-cache" && s.root.Kind != "go-module" {
		s.setTask(&o)
	}
	o.Allocated, err = Allocated(ctx, path)
	if err != nil {
		o.Issue = "allocation unavailable"
		s.complete = false
	}
	if id, err := guard.Identity(path); err != nil || id != o.Identity {
		s.complete = false
		return
	}
	s.rows = append(s.rows, o)
}
