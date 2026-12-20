// Package reuse creates local worktrees, shared Python environments and independent copies.
package reuse

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// local rejects symlink components, including dangling destination links.
// The caller must control the parent directories throughout the operation.
func local(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("expected a clean absolute path")
	}
	for p := path; p != "/"; p = filepath.Dir(p) {
		if runtime.GOOS == "darwin" && (p == "/var" || p == "/tmp") {
			break
		}
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symbolic link in path")
		}
	}
	return nil
}

func vacant(path string) error {
	if err := local(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return os.ErrExist
}

// Worktree creates a new branch at a local commit and checks it out in a new directory.
func Worktree(ctx context.Context, repo, dest, branch, base string) error {
	if err := local(repo); err != nil {
		return err
	}
	if err := vacant(dest); err != nil {
		return err
	}
	if branch == "" || branch == "HEAD" || strings.HasPrefix(branch, "-") || base == "" || strings.HasPrefix(base, "-") {
		return errors.New("invalid branch or base")
	}
	if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
		return errors.New("expected a local checkout root")
	}
	git := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "submodule.recurse=false"}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ALLOW_PROTOCOL=", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0"}
		out, err := cmd.Output()
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil {
			return "", errors.New("git " + args[0] + " failed")
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := git("check-ref-format", "refs/heads/"+branch); err != nil {
		return err
	}
	commit, err := git("rev-parse", "--verify", "--end-of-options", base+"^{commit}")
	if err != nil {
		return err
	}
	_, err = git("worktree", "add", "--no-track", "-b", branch, "--", dest, commit)
	return err
}
