// Package reuse creates local worktrees, shared Python environments and independent copies.
package reuse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/inventory"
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
	_, err := WorktreeChecked(ctx, repo, dest, branch, base, nil)
	return err
}

var unsafeCheckout = errors.New("unsafe or changed worktree metadata")

// Creation binds a checkout to the directory reserved before Git ran.
type Creation struct {
	Identity, Branch, Origin, SHA string
	dest                          string
	admin                         administration
}

type administration struct {
	gitdir, common      string
	gitInfo, commonInfo os.FileInfo
}

func (a administration) same(b administration) bool {
	return a.gitdir == b.gitdir && a.common == b.common &&
		os.SameFile(a.gitInfo, b.gitInfo) && os.SameFile(a.commonInfo, b.commonInfo)
}

// Resolve a protected path even when only its parent exists. Never treat
// a dangling link as a missing directory.
func physical(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", unsafeCheckout
	}
	for p := path; ; p = filepath.Dir(p) {
		_, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) && p != "/" {
			continue
		}
		if err != nil {
			return "", unsafeCheckout
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", unsafeCheckout
		}
		return filepath.Join(real, strings.TrimPrefix(path, p)), nil
	}
}

func isolated(path string, protected []string) error {
	if path == "/" || !utf8.ValidString(path) || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return unsafeCheckout
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return unsafeCheckout
	}
	// Check each component before looking up its children.
	dir := "/"
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if strings.EqualFold(part, ".bb") {
			return unsafeCheckout
		}
		dir = filepath.Join(dir, part)
		if runtime.GOOS == "darwin" && (dir == "/var" || dir == "/tmp") {
			continue
		}
		st, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return unsafeCheckout
		}
	}
	real, err := physical(path)
	if err != nil {
		return err
	}
	for _, q := range protected {
		other, err := physical(q)
		if err != nil {
			return err
		}
		for _, pair := range [][2]string{{path, q}, {real, other}} {
			a, b := strings.ToLower(pair[0]), strings.ToLower(pair[1])
			if a == "/" || b == "/" || strings.HasPrefix(a+"/", b+"/") || strings.HasPrefix(b+"/", a+"/") {
				return unsafeCheckout
			}
		}
		// Filesystem aliases may not have the same Unicode spelling.
		if hasAncestor(real, other) || hasAncestor(other, real) {
			return unsafeCheckout
		}
	}
	return nil
}

func hasAncestor(path, ancestor string) bool {
	want, err := os.Stat(ancestor)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for p := path; p != "/"; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || os.SameFile(info, want) {
			return true
		}
	}
	return false
}

// Resolve relative Git pointers against the physical containing directory.
// Cleaning a symlink followed by ".." would hide the actual target.
func pointer(path, prefix string, protected []string) (string, error) {
	if err := local(path); err != nil {
		return "", err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	const limit = 8192
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() > limit {
		return "", unsafeCheckout
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", unsafeCheckout
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || opened.Sys().(*syscall.Stat_t).Nlink != 1 || opened.Size() != st.Size() {
		return "", unsafeCheckout
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || int64(len(data)) != st.Size() {
		return "", unsafeCheckout
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, after) || after.Sys().(*syscall.Stat_t).Nlink != 1 || after.Size() != st.Size() {
		return "", unsafeCheckout
	}
	v, ok := strings.CutPrefix(strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), prefix)
	if !ok || v == "" || filepath.Clean(v) != v {
		return "", unsafeCheckout
	}
	if !filepath.IsAbs(v) {
		dir, err := physical(filepath.Dir(path))
		if err != nil {
			return "", err
		}
		v = filepath.Join(dir, v)
	}
	if err := isolated(v, protected); err != nil {
		return "", err
	}
	return physical(v)
}

func inspectAdmin(repo string, protected []string) (administration, error) {
	var a administration
	if err := isolated(repo, protected); err != nil {
		return a, err
	}
	marker := filepath.Join(repo, ".git")
	st, err := os.Lstat(marker)
	if err != nil {
		return a, unsafeCheckout
	}
	if st.IsDir() {
		a.gitdir, err = physical(marker)
	} else {
		a.gitdir, err = pointer(marker, "gitdir: ", protected)
	}
	if err != nil {
		return a, err
	}
	a.gitInfo, err = os.Lstat(a.gitdir)
	if err != nil || !a.gitInfo.IsDir() {
		return a, unsafeCheckout
	}
	a.common, err = pointer(filepath.Join(a.gitdir, "commondir"), "", protected)
	if errors.Is(err, os.ErrNotExist) {
		a.common = a.gitdir
	} else if err != nil || filepath.Dir(a.gitdir) != filepath.Join(a.common, "worktrees") {
		return a, unsafeCheckout
	} else {
		back, err := pointer(filepath.Join(a.gitdir, "gitdir"), "", protected)
		expected, e := physical(marker)
		if err != nil || e != nil || back != expected {
			return a, unsafeCheckout
		}
	}
	a.commonInfo, err = os.Lstat(a.common)
	if err != nil || !a.commonInfo.IsDir() {
		return a, unsafeCheckout
	}
	return a, nil
}

// Check revalidates both the administrative directories and the checkout
// after waiting for a lock. A replacement can have the same branch and SHA.
func (c Creation) Check(ctx context.Context, dest string, protected []string) error {
	if dest != c.dest || c.Identity == "" {
		return unsafeCheckout
	}
	now, err := inspectAdmin(dest, protected)
	if err != nil || !c.admin.same(now) {
		return unsafeCheckout
	}
	o, err := inventory.Inspect(ctx, inventory.Root{Path: filepath.Dir(dest), Kind: "worktree"}, dest, protected)
	if err != nil {
		return err
	}
	if o.Identity != c.Identity || o.Branch != c.Branch || o.SHA != c.SHA || o.Origin != c.Origin {
		return unsafeCheckout
	}
	return nil
}

// WorktreeChecked requires a trusted local checkout and caller-controlled
// parents. Reftable checkouts return a zero Creation on success because
// inventory cannot verify their refs. Never delete a directory to recover from a failed creation.
func WorktreeChecked(ctx context.Context, repo, dest, branch, base string, protected []string) (created Creation, err error) {
	var empty Creation
	if branch == "" || branch == "HEAD" || strings.HasPrefix(branch, "-") || base == "" || strings.HasPrefix(base, "-") {
		return empty, errors.New("invalid branch or base")
	}
	if _, err := guard.Identity(repo); err != nil {
		return empty, err
	}
	if err := isolated(dest, protected); err != nil {
		return empty, err
	}
	if err := vacant(dest); err != nil {
		return empty, err
	}
	for part := range strings.SplitSeq(dest, "/") {
		if strings.EqualFold(part, ".git") {
			return empty, unsafeCheckout
		}
	}
	src, err := inspectAdmin(repo, protected)
	if err != nil {
		return empty, err
	}
	if err := isolated(dest, []string{src.common}); err != nil {
		return empty, err
	}
	// Branch names become filesystem paths. Validate before joining them.
	if filepath.Clean(branch) != branch || !filepath.IsLocal(branch) {
		return empty, unsafeCheckout
	}
	for _, name := range []string{"worktrees", "config", "objects", "HEAD", "packed-refs", "reftable", "refs/heads", "logs/refs/heads/" + branch} {
		if err := isolated(filepath.Join(src.common, name), nil); err != nil {
			return empty, err
		}
	}
	// Only reftable may place a regular file at refs/heads to block loose refs.
	heads := filepath.Join(src.common, "refs", "heads")
	st, statErr := os.Lstat(heads)
	placeholder := statErr == nil && st.Mode().IsRegular()
	if placeholder {
		if st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return empty, unsafeCheckout
		}
	} else if err := isolated(filepath.Join(heads, branch), nil); err != nil {
		return empty, err
	}
	git := func(dir string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "submodule.recurse=false"}, args...)...)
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
	if _, err := git(repo, "check-ref-format", "refs/heads/"+branch); err != nil {
		return empty, err
	}
	// Check Git's view as well as the raw pointers before any mutation.
	dirs, err := git(repo, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
	if err != nil {
		return empty, err
	}
	if dirs != src.gitdir+"\n"+src.common {
		return empty, unsafeCheckout
	}
	format, err := git(repo, "rev-parse", "--show-ref-format")
	if err != nil {
		return empty, err
	}
	if placeholder && format != "reftable" {
		return empty, unsafeCheckout
	}
	commit, err := git(repo, "rev-parse", "--verify", "--end-of-options", base+"^{commit}")
	if err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return empty, err
	}
	if err := isolated(dest, protected); err != nil {
		return empty, err
	}
	if err := os.Mkdir(dest, 0700); err != nil {
		return empty, err
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("destination reserved. Inspect it before retrying: %w", err)
		}
	}()
	id, err := guard.Identity(dest)
	if err != nil {
		return empty, err
	}
	current, err := inspectAdmin(repo, protected)
	if err != nil || !src.same(current) {
		return empty, unsafeCheckout
	}
	if _, err := git(repo, "worktree", "add", "--no-track", "-b", branch, "--", dest, commit); err != nil {
		return empty, err
	}
	admin, err := inspectAdmin(dest, protected)
	if err != nil || admin.common != src.common || !os.SameFile(admin.commonInfo, src.commonInfo) {
		return empty, unsafeCheckout
	}
	if format == "reftable" {
		// Git can verify this checkout, but inventory cannot authorize it.
		actual, err := guard.Identity(dest)
		if err != nil || actual != id || admin.gitdir == admin.common {
			return empty, unsafeCheckout
		}
		top, err := physical(dest)
		if err != nil {
			return empty, err
		}
		view, err := git(dest, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-dir", "--git-common-dir", "--show-ref-format")
		if err != nil || view != top+"\n"+admin.gitdir+"\n"+admin.common+"\nreftable" {
			return empty, unsafeCheckout
		}
		ref, err := git(dest, "symbolic-ref", "--no-recurse", "HEAD")
		if err != nil || ref != "refs/heads/"+branch {
			return empty, unsafeCheckout
		}
		head, err := git(dest, "rev-parse", "--verify", "HEAD^{commit}")
		if err != nil || head != commit {
			return empty, unsafeCheckout
		}
		return empty, nil
	}
	o, err := inventory.Inspect(ctx, inventory.Root{Path: filepath.Dir(dest), Kind: "worktree"}, dest, protected)
	if err != nil {
		return empty, err
	}
	if o.Identity != id || o.Branch != branch || o.SHA != commit {
		return empty, unsafeCheckout
	}
	return Creation{Identity: id, Branch: branch, SHA: commit, Origin: o.Origin, dest: dest, admin: admin}, nil
}
