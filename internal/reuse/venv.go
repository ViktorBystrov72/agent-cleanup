package reuse

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var pin = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?==[0-9][A-Za-z0-9.!+_-]*$`)

func requirements(lock string) ([]byte, []string, error) {
	if lock == "" {
		return nil, nil, nil
	}
	if err := local(lock); err != nil {
		return nil, nil, err
	}
	info, err := os.Lstat(lock)
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, errors.New("expected a regular lock file")
	}
	data, err := os.ReadFile(lock)
	if err != nil {
		return nil, nil, err
	}
	var pins []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !pin.MatchString(line) {
			return nil, nil, errors.New("expected exact name==version pins")
		}
		pins = append(pins, line)
	}
	return data, pins, nil
}

func pythonRun(ctx context.Context, python string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, python, append([]string{"-I", "-B"}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_CACHE_DIR=1"}

	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", errors.New("python " + args[1] + " failed")
	}
	return string(out), nil
}

func digest(path string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %o ", p[len(path):], info.Mode())
		switch {
		case d.IsDir():
			return nil
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			fmt.Fprintf(h, "%q", target)
			return err
		case info.Mode().IsRegular():
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "%d:", info.Size())
			_, err = io.Copy(h, f)
			return errors.Join(err, f.Close())
		default:
			return errors.New("unexpected environment entry")
		}
	})
	return fmt.Sprintf("%x", h.Sum(nil)), err
}

func acquire(ctx context.Context, dir *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// Venv returns a verified environment shared by interpreter, platform and lock
// contents. An empty lock path requests a bare environment without pip.
func Venv(ctx context.Context, root, python, lock string) (string, error) {
	if err := local(root); err != nil {
		return "", err
	}
	data, pins, err := requirements(lock)
	if err != nil {
		return "", err
	}
	exe, err := exec.LookPath(python)
	if err != nil || !filepath.IsAbs(exe) {
		return "", errors.New("expected a trusted Python executable")
	}
	identity, err := pythonRun(ctx, exe, "-c", `import sys, sysconfig, platform; print((sys.executable,sys.version,sys.implementation.name,sysconfig.get_platform(),sysconfig.get_config_var("SOABI"),platform.machine()))`)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	binary, err := digest(resolved)
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(exe+"\x00"+identity+"\x00"+binary+"\x00"+string(data))))
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	dir, err := os.Open(root)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if err := acquire(ctx, dir); err != nil {
		return "", err
	}
	marker := filepath.Join(root, key+".ready")
	if info, err := os.Lstat(marker); err == nil {
		if !info.Mode().IsRegular() || info.Size() > 256 {
			return "", errors.New("invalid environment record")
		}
		record, err := os.ReadFile(marker)
		if err != nil {
			return "", err
		}
		name, sum, ok := strings.Cut(string(record), " ")
		if !ok || filepath.Base(name) != name || !strings.HasPrefix(name, key+"-") {
			return "", errors.New("invalid environment record")
		}
		path := filepath.Join(root, name)
		actual, err := digest(path)
		if err != nil || actual != sum {
			return "", errors.New("environment missing or modified")
		}
		return path, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	// Keep the original directory name: generated scripts contain absolute paths.
	path, err := os.MkdirTemp(root, key+"-")
	if err != nil {
		return "", err
	}
	args := []string{"-m", "venv"}
	if len(pins) == 0 {
		args = append(args, "--without-pip")
	}
	if _, err := pythonRun(ctx, exe, append(args, path)...); err != nil {
		return "", err
	}
	py := filepath.Join(path, "bin", "python")
	if _, err := pythonRun(ctx, py, "-c", `import os, sys
if sys.prefix == sys.base_prefix or not os.path.samefile(sys.prefix, sys.argv[1]):
    sys.exit(1)`, path); err != nil {
		return "", errors.New("cannot verify virtual environment")
	}
	if len(pins) > 0 {
		install := []string{"-m", "pip", "install", "--no-input", "--only-binary=:all:", "--no-deps"}
		if _, err := pythonRun(ctx, py, append(install, pins...)...); err != nil {
			return "", err
		}
		if _, err := pythonRun(ctx, py, "-m", "pip", "check"); err != nil {
			return "", err
		}
	}
	sum, err := digest(path)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(root, ".record-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, err = fmt.Fprintf(tmp, "%s %s", filepath.Base(path), sum)
	if err := errors.Join(err, tmp.Close()); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), marker); err != nil {
		return "", err
	}
	return path, nil
}
