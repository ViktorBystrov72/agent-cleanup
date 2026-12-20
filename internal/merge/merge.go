// Package merge verifies linked worktrees against their merged source revisions.
package merge

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
)

var (
	errTree  = errors.New("cannot verify linked worktree identity")
	errDirty = errors.New("worktree contains local changes or protected files")
	notePath = regexp.MustCompile(`^openspec/changes/[^/]+/notes\.md(\.lock)?$`)
)

// Check verifies local ownership and cleanliness and queries the trusted provider.
// Hosts maps exact hostnames to token values, including empty values for public APIs.
// The caller enforces session, lease and completion policy under its registry lock.
func Check(ctx context.Context, r model.Resource, hosts map[string]string, allowNotes bool, protected ...string) error {
	if r.Branch == "" || r.Target == "" || r.Origin == "" || r.SHA == "" || r.Shared || (r.Kind != "worktree" && r.Kind != "task-worktree") {
		return errTree
	}
	if err := local(ctx, r, allowNotes, protected...); err != nil {
		return err
	}
	return merged(ctx, r, hosts)
}

// RemoveChecked repeats Check under the caller's lock. After network I/O,
// it requires a successful active-process check and a final local inspection.
// Git removes only the linked tree and keeps its branch.
func RemoveChecked(ctx context.Context, r model.Resource, hosts map[string]string, allowNotes bool, revalidate func() error, protected ...string) error {
	if revalidate == nil {
		return errors.New("active-process check required")
	}
	if err := Check(ctx, r, hosts, allowNotes, protected...); err != nil {
		return err
	}
	if err := revalidate(); err != nil {
		return err
	}
	if err := local(ctx, r, allowNotes, protected...); err != nil {
		return err
	}
	if _, err := git(ctx, r.Path, "worktree", "remove", "--", r.Path); err != nil {
		return errors.New("git refused worktree removal")
	}
	return nil
}

// Do not inherit Git overrides, credential helpers or user configuration.
// Disable optional index writes, hooks, fsmonitor and lazy network fetches.
func command(ctx context.Context, path string, args ...string) *exec.Cmd {
	options := []string{
		"-C", path,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.untrackedCache=false",
		"-c", "core.ignoreStat=false",
		"-c", "core.trustctime=true",
		"-c", "core.checkStat=default",
		"-c", "core.filemode=true",
		"-c", "core.ignorecase=false",
	}
	cmd := exec.CommandContext(ctx, "git", append(options, args...)...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1",
		"GIT_ALLOW_PROTOCOL=", "GIT_TERMINAL_PROMPT=0",
	}
	return cmd
}

func git(ctx context.Context, path string, args ...string) (string, error) {
	out, err := command(ctx, path, args...).Output()
	if err != nil {
		return "", errors.New("git verification failed")
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

// Require canonical paths throughout, including Git metadata outside the
// checkout. A symlinked ancestor could otherwise hide a protected directory.
func safeDirectory(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	for part := range strings.SplitSeq(path, string(filepath.Separator)) {
		if strings.EqualFold(part, ".bb") {
			return false
		}
	}
	real, err := filepath.EvalSymlinks(path)
	return err == nil && real == path
}

func local(ctx context.Context, r model.Resource, allowNotes bool, protected ...string) error {
	path := r.Path
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !safeDirectory(path) {
		return errTree
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || fmt.Sprintf("%d:%d", st.Dev, st.Ino) != r.Identity {
		return errTree
	}
	dot, err := os.Lstat(filepath.Join(path, ".git"))
	if err != nil || !dot.Mode().IsRegular() {
		return errTree
	}
	dirs, err := git(ctx, path, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-dir", "--git-common-dir")
	parts := strings.Split(dirs, "\n")
	if err != nil || len(parts) != 3 || parts[0] != path || filepath.Dir(parts[1]) != filepath.Join(parts[2], "worktrees") {
		return errTree
	}
	admin, common := parts[1], parts[2]
	if !safeDirectory(admin) || !safeDirectory(common) || !outside(common, protected) {
		return errTree
	}
	back, err := os.ReadFile(filepath.Join(admin, "gitdir"))
	if err != nil || strings.TrimSuffix(string(back), "\n") != filepath.Join(path, ".git") {
		return errTree
	}
	if err := idle(admin, common); err != nil {
		return err
	}
	return clean(ctx, r, allowNotes)
}

func idle(admin, common string) error {
	for _, dir := range []string{admin, common} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return errTree
		}
		for _, e := range entries {
			name := e.Name()
			operationHead := strings.HasSuffix(name, "_HEAD") && name != "FETCH_HEAD" && name != "ORIG_HEAD"
			if strings.HasSuffix(name, ".lock") || operationHead || strings.HasPrefix(name, "BISECT_") {
				return errors.New("git operation in progress")
			}
			switch name {
			case "locked", "rebase-apply", "rebase-merge", "sequencer", "MERGE_MSG", "AUTO_MERGE":
				return errors.New("locked worktree or unfinished git operation")
			}
		}
	}
	return nil
}

func clean(ctx context.Context, r model.Resource, allowNotes bool) error {
	path := r.Path
	// Status can invoke clean/process filters even when hooks are disabled.
	keys, err := git(ctx, path, "config", "--name-only", "--list", "-z")
	if err != nil {
		return errTree
	}
	for key := range strings.SplitSeq(keys, "\x00") {
		if strings.HasPrefix(key, "filter.") || key == "core.worktree" || key == "core.sparsecheckout" {
			return errors.New("unsupported worktree configuration")
		}
	}
	for _, check := range []struct {
		want string
		args []string
	}{
		{r.Origin, []string{"config", "--get-all", "remote.origin.url"}},
		{r.Origin, []string{"remote", "get-url", "--all", "origin"}},
		{"refs/heads/" + r.Branch, []string{"symbolic-ref", "HEAD"}},
		{r.SHA, []string{"rev-parse", "--verify", "HEAD^{commit}"}},
	} {
		value, err := git(ctx, path, check.args...)
		if err != nil || value != check.want {
			return errMismatch
		}
	}
	if err := checkFiles(ctx, path, allowNotes); err != nil {
		return err
	}
	status, err := git(ctx, path, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none")
	if err != nil || status != "" {
		return errDirty
	}
	return nil
}

// Walk the tree directly so ignored files and nested repositories cannot
// disappear behind a status configuration or an ignored parent directory.
func checkFiles(ctx context.Context, path string, allowNotes bool) error {
	files, err := git(ctx, path, "ls-files", "-v", "--stage", "-z")
	if err != nil {
		return errDirty
	}
	tracked := map[string]bool{}
	for entry := range strings.SplitSeq(files, "\x00") {
		if entry == "" {
			continue
		}
		meta, name, ok := strings.Cut(entry, "\t")
		if !ok || !strings.HasPrefix(meta, "H ") || strings.HasPrefix(meta, "H 160000") || notePath.MatchString(name) {
			return errDirty
		}
		tracked[name] = true
	}
	if err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return errDirty
		}
		if p == path {
			return nil
		}
		name := strings.TrimPrefix(p, path+"/")
		if name == ".git" {
			return nil
		}
		if strings.EqualFold(d.Name(), ".git") {
			return errDirty
		}
		if d.IsDir() {
			return nil
		}
		if tracked[name] {
			return nil
		}
		if !allowNotes || !notePath.MatchString(name) || !d.Type().IsRegular() {
			return errDirty
		}
		if _, err := git(ctx, path, "check-ignore", "-q", "--", name); err != nil {
			return errDirty
		}
		return nil
	}); err != nil {
		return errDirty
	}
	return nil
}

// The common directory contains the administrative entry removed by Git.
// Protect configured paths even when BB lives outside its default location.
func outside(path string, protected []string) bool {
	for _, root := range append(append([]string{}, protected...), os.Getenv("BB_HOME"), os.Getenv("BB_DATA_DIR")) {
		if root == "" {
			continue
		}
		if !filepath.IsAbs(root) || root == "/" {
			return false
		}
		base := filepath.Clean(root)
		for {
			_, e := os.Lstat(base)
			if e == nil {
				break
			}
			if !os.IsNotExist(e) || base == "/" {
				return false
			}
			base = filepath.Dir(base)
		}
		real, e := filepath.EvalSymlinks(base)
		if e != nil {
			return false
		}
		for _, q := range []string{root, filepath.Join(real, strings.TrimPrefix(root, base))} {
			a, b := strings.ToLower(path)+"/", strings.ToLower(filepath.Clean(q))+"/"
			if strings.HasPrefix(a, b) || strings.HasPrefix(b, a) {
				return false
			}
		}
	}
	return true
}
