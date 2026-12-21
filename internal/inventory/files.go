package inventory

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

var unsafePath = errors.New("unsafe or inaccessible inventory path")

func canonical(p string) string {
	if runtime.GOOS == "darwin" {
		for _, base := range []string{"/var", "/tmp"} {
			if p == base || strings.HasPrefix(p, base+"/") {
				return "/private" + p
			}
		}
	}
	return p
}

func safePath(p string, git bool) bool {
	if !filepath.IsAbs(p) || p == "/" || filepath.Clean(p) != p || !utf8.ValidString(p) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return false
	}
	for part := range strings.SplitSeq(p, "/") {
		if strings.EqualFold(part, ".bb") || (!git && strings.EqualFold(part, ".git")) {
			return false
		}
	}
	return true
}

type fileID struct{ dev, ino uint64 }

func identity(info os.FileInfo) fileID {
	return fileID{device(info), info.Sys().(*syscall.Stat_t).Ino}
}

type protection struct {
	paths            []string
	roots, ancestors map[fileID]bool
}

func pathPrefix(p string) string {
	return strings.TrimSuffix(strings.ToLower(canonical(p)), "/") + "/"
}

// Resolve configured aliases once per scan. Missing leaves are allowed, but
// a dangling link, a cycle or an inaccessible parent cannot prove isolation.
func prepareProtection(paths []string) (protection, error) {
	var out protection
	if len(paths) == 0 {
		return out, nil
	}
	out.roots = make(map[fileID]bool)
	out.ancestors = make(map[fileID]bool)
	seen := make(map[string]fileID)
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return protection{}, unsafePath
		}
		base := path
		for {
			_, err := os.Lstat(base)
			if err == nil {
				break
			}
			if !errors.Is(err, os.ErrNotExist) || base == "/" {
				return protection{}, unsafePath
			}
			base = filepath.Dir(base)
		}
		real, err := filepath.EvalSymlinks(base)
		if err != nil {
			return protection{}, unsafePath
		}
		info, err := os.Stat(base)
		if err != nil || base != path && !info.IsDir() {
			return protection{}, unsafePath
		}
		if base == path {
			out.roots[identity(info)] = true
		}
		for dir := real; ; dir = filepath.Dir(dir) {
			if _, ok := seen[dir]; ok {
				break
			}
			st, err := os.Lstat(dir)
			if err != nil || st.Mode()&os.ModeSymlink != 0 {
				return protection{}, unsafePath
			}
			seen[dir] = identity(st)
			out.ancestors[seen[dir]] = true
		}
		if seen[real] != identity(info) {
			return protection{}, unsafePath
		}
		lexical := pathPrefix(path)
		resolved := pathPrefix(filepath.Join(real, strings.TrimPrefix(path, base)))
		out.paths = append(out.paths, lexical)
		if resolved != lexical {
			out.paths = append(out.paths, resolved)
		}
	}
	return out, nil
}

func (b protection) blocked(p string, subtree bool) bool {
	if len(b.paths) == 0 {
		return false
	}
	p = pathPrefix(p)
	for _, q := range b.paths {
		if strings.HasPrefix(p, q) || subtree && strings.HasPrefix(q, p) {
			return true
		}
	}
	return false
}

// Pin one directory at a time. Never resolve a multi-component path through
// a checked parent that could have been replaced since the previous lookup.
func child(parent *os.Root, name string, want os.FileInfo) (*os.Root, error) {
	if !want.IsDir() {
		return nil, unsafePath
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, unsafePath
	}
	got, err := dir.Stat(".")
	if err != nil || !os.SameFile(want, got) {
		dir.Close()
		return nil, unsafePath
	}
	return dir, nil
}

func directory(p string) (*os.Root, error) {
	return (protection{}).directory(p, false)
}

func (b protection) directory(p string, subtree bool) (*os.Root, error) {
	dir, err := os.OpenRoot("/")
	if err != nil {
		return nil, unsafePath
	}
	rest := strings.TrimPrefix(canonical(p), "/")
	for rest != "" {
		part, tail, _ := strings.Cut(rest, "/")
		rest = tail
		if part == "" {
			continue
		}
		info, err := dir.Lstat(part)
		if err != nil {
			dir.Close()
			return nil, err
		}
		if b.roots[identity(info)] || subtree && rest == "" && b.ancestors[identity(info)] {
			dir.Close()
			return nil, unsafePath
		}
		next, err := child(dir, part, info)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func device(info os.FileInfo) uint64 { return uint64(info.Sys().(*syscall.Stat_t).Dev) }

// Allocated counts filesystem blocks, including directory blocks and each
// hard-linked inode once. A partial total is never reported as a measurement.
func Allocated(ctx context.Context, path string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	if !safePath(path, false) {
		return -1, unsafePath
	}
	parent, err := directory(filepath.Dir(canonical(path)))
	if err != nil {
		return -1, unsafePath
	}
	defer parent.Close()
	name := filepath.Base(path)
	info, err := parent.Lstat(name)
	if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
		return -1, unsafePath
	}
	m := measurement{dev: device(info), links: make(map[uint64]bool)}
	if err := m.add(ctx, parent, name, info); err != nil {
		return -1, err
	}
	return m.bytes, nil
}

type measurement struct {
	dev   uint64
	links map[uint64]bool
	bytes int64
}

func (m *measurement) add(ctx context.Context, parent *os.Root, name string, info os.FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if device(info) != m.dev {
		return unsafePath
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() && st.Nlink > 1 {
		ino := uint64(st.Ino)
		if m.links[ino] {
			return nil
		}
		m.links[ino] = true
	}
	if st.Blocks < 0 || st.Blocks > (math.MaxInt64-m.bytes)/512 {
		return unsafePath
	}
	m.bytes += st.Blocks * 512
	if !info.IsDir() {
		return nil
	}
	dir, err := child(parent, name, info)
	if err != nil {
		return unsafePath
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return unsafePath
	}
	defer f.Close()
	for {
		names, err := f.Readdirnames(256)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return unsafePath
		}
		for _, n := range names {
			if strings.EqualFold(n, ".bb") {
				return unsafePath
			}
			entry, err := dir.Lstat(n)
			if err != nil {
				return unsafePath
			}
			if err = m.add(ctx, dir, n, entry); err != nil {
				return err
			}
		}
	}
}
