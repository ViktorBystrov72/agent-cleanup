package reuse

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Clone copies a regular file or directory without replacing existing entries.
// Symbolic links and special files are rejected.
func Clone(src, dst string) error { return clone(src, dst, cloneFile) }

type copier func(*os.File, string) error

func clone(src, dst string, fast copier) error {
	if err := local(src); err != nil {
		return err
	}
	if err := vacant(dst); err != nil {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	// Compare identities to catch case-insensitive paths and system aliases.
	if info.IsDir() {
		for p := filepath.Dir(dst); ; p = filepath.Dir(p) {
			parent, err := os.Stat(p)
			if err != nil {
				return err
			}
			if os.SameFile(info, parent) {
				return errors.New("destination inside source")
			}
			if p == "/" {
				break
			}
		}
	}
	return copyEntry(src, dst, fast)
}

func copyEntry(src, dst string, fast copier) error {
	before, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !before.IsDir() && !before.Mode().IsRegular() {
		return errors.New("unsupported file type")
	}
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, info) {
		return errors.New("source changed during copy")
	}
	if info.IsDir() {
		entries, err := in.ReadDir(-1)
		if err != nil {
			return err
		}
		if err := os.Mkdir(dst, 0700); err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyEntry(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name()), fast); err != nil {
				return err
			}
		}
		return nil
	}
	if err := fast(in, dst); err == nil || !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm()&0700)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}
