package scheduling

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

type file struct {
	path string
	info os.FileInfo
	data []byte
}

// Resolve a settings link once and replace only its regular-file target.
func read(path string, follow bool) (file, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return file{path: path}, nil
	}
	if err != nil {
		return file{}, err
	}
	if follow && info.Mode()&os.ModeSymlink != 0 {
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return file{}, err
		}
		info, err = os.Lstat(path)
		if err != nil {
			return file{}, err
		}
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return file{}, fmt.Errorf("unsafe scheduling file %s", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	return file{path, info, data}, err
}

func (f file) check() error {
	now, err := read(f.path, false)
	if err != nil {
		return err
	}
	if f.info == nil && now.info == nil {
		return nil
	}
	if f.info == nil || now.info == nil || !os.SameFile(now.info, f.info) || now.info.Mode() != f.info.Mode() || !bytes.Equal(now.data, f.data) {
		return fmt.Errorf("concurrent edit to %s", filepath.Base(f.path))
	}
	return nil
}

// A nil payload removes a verified file. Empty files have a non-nil payload.
func (f file) replace(data []byte, mode os.FileMode) error {
	if data == nil {
		if err := f.check(); err != nil {
			return err
		}
		return os.Remove(f.path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".agent-cleanup-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = f.check(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.path)
}

type transaction []func() error

func (t *transaction) rollback() error {
	var err error
	for i := len(*t) - 1; i >= 0; i-- {
		err = errors.Join(err, (*t)[i]())
	}
	return err
}

func (t *transaction) mkdir(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := t.mkdir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	*t = append(*t, func() error {
		current, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !os.SameFile(info, current) {
			return errors.New("directory changed during rollback")
		}
		return os.Remove(path)
	})
	return nil
}

func (t *transaction) write(f file, data []byte) error {
	if bytes.Equal(f.data, data) && (f.info == nil) == (data == nil) {
		return f.check()
	}
	if err := t.mkdir(filepath.Dir(f.path)); err != nil {
		return err
	}
	mode := os.FileMode(0600)
	if f.info != nil {
		mode = f.info.Mode().Perm()
	}
	if err := f.replace(data, mode); err != nil {
		return err
	}
	after, err := read(f.path, false)
	if err != nil {
		return err
	}
	if !bytes.Equal(after.data, data) || (after.info == nil) != (data == nil) {
		return errors.New("file changed during install")
	}
	*t = append(*t, func() error { return after.replace(f.data, mode) })
	return nil
}
